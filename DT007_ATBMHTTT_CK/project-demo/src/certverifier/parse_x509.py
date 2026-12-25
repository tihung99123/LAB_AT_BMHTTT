"""Parse chứng thư PEM/DER thành CertificateRecord. Không quyết định trust."""
from __future__ import annotations

import base64
import hashlib
import re
from datetime import timezone

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .models import CertificateRecord

_PEM_BLOCK = re.compile(
    rb"-----BEGIN (?:TRUSTED )?CERTIFICATE-----.*?-----END (?:TRUSTED )?CERTIFICATE-----",
    re.DOTALL,
)


class ParseError(Exception):
    """Không đọc được chứng thư."""


def load_pem_certificates(data: bytes) -> list[x509.Certificate]:
    """Đọc mọi certificate trong một blob PEM."""
    certs = []
    for block in _PEM_BLOCK.findall(data):
        body = re.sub(rb"-----[^-]+-----", b"", block)
        der = base64.b64decode(b"".join(body.split()))
        certs.append(x509.load_der_x509_certificate(der))
    return certs


def load_certificate(data: bytes) -> x509.Certificate:
    """Đọc đúng một certificate (PEM hoặc DER)."""
    if b"-----BEGIN" in data:
        certs = load_pem_certificates(data)
        if not certs:
            raise ParseError("PEM không chứa CERTIFICATE block")
        if len(certs) > 1:
            raise ParseError(f"PEM chứa {len(certs)} certificate, cần đúng 1")
        return certs[0]
    return x509.load_der_x509_certificate(data)


def _iso(dt) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _key_info(cert: x509.Certificate) -> tuple[str, int | None]:
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        return "RSA", key.key_size
    if isinstance(key, ec.EllipticCurvePublicKey):
        return "EC", key.key_size
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448", 456
    return type(key).__name__, None


def _signature_hash(cert: x509.Certificate) -> str | None:
    alg = cert.signature_hash_algorithm
    return alg.name.upper().replace("_", "-") if alg else None


def _san(cert: x509.Certificate) -> tuple[bool, list[str], list[str], list[str]]:
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        return False, [], [], []
    san = ext.value
    dns = list(san.get_values_for_type(x509.DNSName))
    ips = [str(ip) for ip in san.get_values_for_type(x509.IPAddress)]
    other = [f"{type(v).__name__}:{v}" for v in san if not isinstance(v, (x509.DNSName, x509.IPAddress))]
    return True, dns, ips, other


def _basic_constraints(cert: x509.Certificate) -> tuple[bool, int | None]:
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        return False, None
    return bc.ca, bc.path_length


def _eku_server_auth(cert: x509.Certificate) -> bool:
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        return False
    return ExtendedKeyUsageOID.SERVER_AUTH in eku


def _common_name(cert: x509.Certificate) -> str | None:
    attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return attrs[0].value if attrs else None


def parse_certificate(data: bytes) -> CertificateRecord:
    """Parse bytes → CertificateRecord. Ném ParseError nếu không đọc được."""
    return parse_with_certificate(data)[0]


def parse_with_certificate(data: bytes) -> tuple[CertificateRecord, x509.Certificate]:
    """Giữ object vừa giải mã cho bước kiểm tra chữ ký trong cùng yêu cầu."""
    try:
        cert = load_certificate(data)
    except ParseError:
        raise
    except Exception as exc:
        raise ParseError(f"không parse được certificate: {exc}") from exc

    key_type, key_size = _key_info(cert)
    has_san, dns, ips, other = _san(cert)
    is_ca, path_len = _basic_constraints(cert)
    validity = cert.not_valid_after_utc - cert.not_valid_before_utc

    return CertificateRecord(
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        serial_hex=format(cert.serial_number, "x"),
        fingerprint_sha256=hashlib.sha256(
            cert.public_bytes(serialization.Encoding.DER)
        ).hexdigest(),
        not_before=_iso(cert.not_valid_before_utc),
        not_after=_iso(cert.not_valid_after_utc),
        validity_days=validity.days if not validity.seconds else validity.total_seconds() / 86400,
        is_ca=is_ca,
        path_length=path_len,
        key_type=key_type,
        key_size=key_size,
        signature_algorithm=cert.signature_algorithm_oid._name,
        signature_hash=_signature_hash(cert),
        sans_dns=dns,
        sans_ip=ips,
        sans_other=other,
        has_san_extension=has_san,
        common_name=_common_name(cert),
        eku_server_auth=_eku_server_auth(cert),
    ), cert


def parse_file(path: str) -> CertificateRecord:
    with open(path, "rb") as fh:
        return parse_certificate(fh.read())
