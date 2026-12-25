"""Policy engine: rule về key, hash, validity, CA constraint. Đọc từ YAML."""
from __future__ import annotations

import hashlib
import pathlib

import yaml

from .models import CertificateRecord, Finding, Severity

WEAK_HASHES_DEFAULT = {"MD5", "SHA-1", "SHA1"}
DEFAULT_MIN_RSA = 2048
DEFAULT_MIN_EC = 256
DEFAULT_MAX_VALIDITY_DAYS = 398


def load_policy(path: str | pathlib.Path) -> tuple[dict, str, str]:
    """Return (policy dict, name, sha256 của file)."""
    raw = pathlib.Path(path).read_bytes()
    policy = yaml.safe_load(raw) or {}
    return policy, str(policy.get("name", pathlib.Path(path).stem)), hashlib.sha256(raw).hexdigest()


def _get(policy: dict, key: str, default):
    return policy.get(key, default)


def _days_until(iso_ts: str, now) -> float:
    from datetime import datetime, timezone

    dt = datetime.strptime(iso_ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    return (dt - now).total_seconds() / 86400.0


def check_algorithm(record: CertificateRecord, policy: dict) -> list[Finding]:
    findings: list[Finding] = []
    weak = {h.upper() for h in _get(policy, "weak_hashes", WEAK_HASHES_DEFAULT)}
    sig_hash = (record.signature_hash or "").upper()

    if sig_hash in weak:
        findings.append(
            Finding(
                rule_id="ALG-001",
                category="algorithm",
                severity=Severity.CRITICAL,
                message=f"Thuật toán băm yếu: {sig_hash}",
                evidence=f"signature_hash={record.signature_hash}",
                remediation="Cấp lại chứng thư với SHA-256 trở lên",
                source="CA/B BRs §7.1.3; RFC 5280 §4.1.1.2",
            )
        )

    min_rsa = int(_get(policy, "min_rsa_bits", DEFAULT_MIN_RSA))
    min_ec = int(_get(policy, "min_ec_bits", DEFAULT_MIN_EC))
    if record.key_type == "RSA" and record.key_size is not None and record.key_size < min_rsa:
        findings.append(
            Finding(
                rule_id="ALG-002",
                category="algorithm",
                severity=Severity.CRITICAL,
                message=f"RSA key quá nhỏ: {record.key_size} bit",
                evidence=f"key_size={record.key_size}, min={min_rsa}",
                remediation=f"Dùng RSA >= {min_rsa} bit",
                source="NIST SP 800-57; CA/B BRs §6.1.5",
            )
        )
    if record.key_type == "EC" and record.key_size is not None and record.key_size < min_ec:
        findings.append(
            Finding(
                rule_id="ALG-003",
                category="algorithm",
                severity=Severity.HIGH,
                message=f"EC key nhỏ hơn profile: {record.key_size} bit",
                evidence=f"key_size={record.key_size}, min={min_ec}",
                remediation=f"Dùng EC >= {min_ec} bit",
                source="NIST SP 800-57",
            )
        )
    return findings


def check_validity(record: CertificateRecord, now) -> list[Finding]:
    findings: list[Finding] = []
    nb = _days_until(record.not_before, now)
    na = _days_until(record.not_after, now)
    if nb > 0:
        findings.append(
            Finding(
                rule_id="TIME-001",
                category="validity",
                severity=Severity.CRITICAL,
                message="Chứng thư chưa có hiệu lực",
                evidence=f"not_before={record.not_before}, còn {nb:.1f} ngày",
                remediation="Kiểm tra đồng hồ hệ thống hoặc chờ tới notBefore",
                source="RFC 5280 §4.1.2.5",
            )
        )
    if na < 0:
        findings.append(
            Finding(
                rule_id="TIME-002",
                category="validity",
                severity=Severity.CRITICAL,
                message="Chứng thư đã hết hạn",
                evidence=f"not_after={record.not_after}, quá hạn {-na:.1f} ngày",
                remediation="Cấp lại chứng thư",
                source="RFC 5280 §4.1.2.5",
            )
        )
    elif na <= 30:
        findings.append(
            Finding(
                rule_id="TIME-003",
                category="validity",
                severity=Severity.LOW,
                message="Chứng thư sắp hết hạn",
                evidence=f"not_after={record.not_after}, còn {na:.1f} ngày",
                remediation="Lên kế hoạch gia hạn",
                source="vận hành",
            )
        )
    return findings


def check_profile(record: CertificateRecord, policy: dict) -> list[Finding]:
    findings: list[Finding] = []
    max_days = int(_get(policy, "max_validity_days", DEFAULT_MAX_VALIDITY_DAYS))
    enforce = bool(_get(policy, "enforce_max_validity", True))

    if enforce and record.validity_days > max_days:
        findings.append(
            Finding(
                rule_id="PROF-001",
                category="profile",
                severity=Severity.MEDIUM,
                message=f"Thời hạn chứng thư vượt profile: {record.validity_days} ngày",
                evidence=f"validity_days={record.validity_days}, max={max_days}",
                remediation=f"Giới hạn thời hạn <= {max_days} ngày",
                source="CA/B BRs §6.3.2 (giá trị profile tự chọn, không phải hằng số chuẩn)",
            )
        )

    if not record.is_ca and not record.has_san_extension:
        findings.append(
            Finding(
                rule_id="PROF-002",
                category="profile",
                severity=Severity.HIGH,
                message="Leaf certificate không có SAN extension",
                evidence=f"sans_dns={record.sans_dns!r}",
                remediation="Thêm SAN dnsName; CN không còn được dùng để định danh",
                source="RFC 6125 §6.4.4; CA/B BRs §7.1.4.2",
            )
        )

    if not record.is_ca and bool(_get(policy, "require_server_auth_eku", False)):
        if not record.eku_server_auth:
            findings.append(
                Finding(
                    rule_id="PROF-003",
                    category="profile",
                    severity=Severity.MEDIUM,
                    message="Leaf thiếu EKU serverAuth",
                    evidence="eku_server_auth=False",
                    remediation="Thêm EKU id-kp-serverAuth",
                    source="RFC 5280 §4.2.1.12",
                )
            )

    if record.is_ca and bool(_get(policy, "leaf_must_not_be_ca", True)):
        findings.append(
            Finding(
                rule_id="PROF-004",
                category="profile",
                severity=Severity.CRITICAL,
                message="Chứng thư được kiểm tra là leaf nhưng có CA=TRUE",
                evidence=f"is_ca={record.is_ca}, path_length={record.path_length}",
                remediation="Không dùng CA certificate như leaf",
                source="RFC 5280 §4.2.1.9",
            )
        )
    return findings


def check_key_usage(record: CertificateRecord, policy: dict) -> list[Finding]:
    if not bool(_get(policy, "require_server_auth_eku", False)) or record.is_ca:
        return []
    return []


def evaluate_policy(record: CertificateRecord, policy: dict, now) -> list[Finding]:
    findings: list[Finding] = []
    findings.extend(check_algorithm(record, policy))
    findings.extend(check_validity(record, now))
    findings.extend(check_profile(record, policy))
    findings.extend(check_key_usage(record, policy))
    return findings
