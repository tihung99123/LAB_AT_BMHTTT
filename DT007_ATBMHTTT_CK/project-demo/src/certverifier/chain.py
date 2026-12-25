"""Chain building offline: chữ ký, CA constraint, path length, trust anchor."""
from __future__ import annotations

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa

from .models import ChainNode, ChainResult, Finding, Severity

MAX_DEPTH = 8


def _verify_signature(child: x509.Certificate, parent: x509.Certificate) -> bool:
    pub = parent.public_key()
    try:
        if isinstance(pub, rsa.RSAPublicKey):
            pub.verify(
                child.signature,
                child.tbs_certificate_bytes,
                padding.PKCS1v15(),
                child.signature_hash_algorithm,
            )
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(
                child.signature,
                child.tbs_certificate_bytes,
                ec.ECDSA(child.signature_hash_algorithm),
            )
        elif isinstance(pub, ed25519.Ed25519PublicKey | ed448.Ed448PublicKey):
            pub.verify(child.signature, child.tbs_certificate_bytes)
        else:
            return False
        return True
    except Exception:
        return False


def _is_ca(cert: x509.Certificate) -> tuple[bool, int | None]:
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        return bc.ca, bc.path_length
    except x509.ExtensionNotFound:
        return False, None


def _fp(cert: x509.Certificate) -> str:
    import hashlib
    from cryptography.hazmat.primitives import serialization

    return hashlib.sha256(
        cert.public_bytes(serialization.Encoding.DER)
    ).hexdigest()


def build_chain(
    leaf: x509.Certificate,
    intermediates: list[x509.Certificate],
    trust_anchors: list[x509.Certificate],
    *,
    optimized: bool = True,
    intermediate_time=None,
) -> ChainResult:
    """Kiểm tra thời hạn CA trung gian chỉ khi profile yêu cầu."""
    if optimized:
        # Tất cả object còn sống trong pool đến khi hàm trả về. Không lưu verdict.
        digests: dict[int, str] = {}

        def fp(cert):
            key = id(cert)
            if key not in digests:
                digests[key] = _fp(cert)
            return digests[key]
    else:
        fp = _fp

    result = ChainResult()
    result.nodes.append(
        ChainNode(
            subject=leaf.subject.rfc4514_string(),
            fingerprint_sha256=fp(leaf),
            is_ca=_is_ca(leaf)[0],
            trusted=False,
        )
    )
    pool = list(intermediates) + list(trust_anchors)
    anchors = {fp(a) for a in trust_anchors}
    current = leaf
    used: set[str] = {fp(leaf)}

    for _ in range(MAX_DEPTH):
        if fp(current) in anchors:
            result.nodes[-1].trusted = True
            result.complete = True
            result.reason = "chạm trust anchor"
            return result

        candidates = [
            c for c in pool if c.subject == current.issuer and fp(c) not in used
        ]
        if not candidates:
            result.reason = f"không tìm được issuer của {current.subject.rfc4514_string()}"
            result.findings.append(
                Finding(
                    rule_id="CHAIN-001",
                    category="chain",
                    severity=Severity.HIGH,
                    message="Chain không hoàn chỉnh: thiếu issuer certificate",
                    evidence=f"issuer={current.issuer.rfc4514_string()}",
                    remediation="Bổ sung intermediate/root tương ứng",
                    source="RFC 5280 §6",
                )
            )
            return result

        verified = [c for c in candidates if _verify_signature(current, c)]
        if not verified:
            result.reason = "không certificate nào xác thực được chữ ký"
            result.findings.append(
                Finding(
                    rule_id="CHAIN-002",
                    category="chain",
                    severity=Severity.CRITICAL,
                    message="Chữ ký trong chain không hợp lệ",
                    evidence=f"subject={current.subject.rfc4514_string()}",
                    remediation="Không tin chain này; kiểm tra lại nguồn certificate",
                    source="RFC 5280 §6.1.3",
                )
            )
            return result

        parent = verified[0]
        parent_is_ca, path_len = _is_ca(parent)
        result.nodes.append(
            ChainNode(
                subject=parent.subject.rfc4514_string(),
                fingerprint_sha256=fp(parent),
                is_ca=parent_is_ca,
                trusted=fp(parent) in anchors,
            )
        )
        used.add(fp(parent))

        if not parent_is_ca:
            result.findings.append(
                Finding(
                    rule_id="CHAIN-003",
                    category="chain",
                    severity=Severity.CRITICAL,
                    message="Issuer không có BasicConstraints CA=TRUE",
                    evidence=f"subject={parent.subject.rfc4514_string()}",
                    remediation="Không dùng certificate này làm CA",
                    source="RFC 5280 §4.2.1.9",
                )
            )
            result.reason = "issuer không phải CA"
            return result

        if path_len is not None:
            below = len(result.nodes) - 2
            if below > path_len:
                result.findings.append(
                    Finding(
                        rule_id="CHAIN-004",
                        category="chain",
                        severity=Severity.CRITICAL,
                        message="Vi phạm pathLenConstraint",
                        evidence=f"path_length={path_len}, số CA bên dưới={below}",
                        remediation="Rút ngắn chain hoặc dùng CA khác",
                        source="RFC 5280 §4.2.1.9",
                    )
                )
                result.reason = "pathLenConstraint vi phạm"
                return result

        if intermediate_time is not None and not result.nodes[-1].trusted:
            before, after = parent.not_valid_before_utc, parent.not_valid_after_utc
            if not before <= intermediate_time <= after:
                early = intermediate_time < before
                result.findings.append(Finding(
                    rule_id="CHAIN-007" if early else "CHAIN-006",
                    category="chain", severity=Severity.HIGH,
                    message="CA trung gian chưa có hiệu lực" if early else "CA trung gian đã hết hạn",
                    evidence=(f"subject={result.nodes[-1].subject}, start={before.isoformat()}, "
                              f"end={after.isoformat()}, at={intermediate_time.isoformat()}"),
                    remediation="Kiểm tra thời điểm xác minh và thay CA trung gian phù hợp",
                    source="DT007 V3 – thời hạn CA trung gian",
                ))
        current = parent

    result.reason = "vượt độ sâu tối đa, nghi loop"
    result.findings.append(
        Finding(
            rule_id="CHAIN-005",
            category="chain",
            severity=Severity.HIGH,
            message="Chain quá sâu hoặc có loop",
            evidence=f"max_depth={MAX_DEPTH}",
            remediation="Kiểm tra lại danh sách intermediate",
            source="RFC 5280 §6",
        )
    )
    return result
