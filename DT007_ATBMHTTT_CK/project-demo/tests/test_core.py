from pathlib import Path

from certverifier.hostname import match_hostname
from certverifier.models import CertificateRecord, Severity
from certverifier.parse_x509 import parse_file
from certverifier.policy import check_algorithm


def record(**overrides):
    data = dict(
        subject="CN=test", issuer="CN=ca", serial_hex="1", fingerprint_sha256="a",
        not_before="2026-01-01T00:00:00Z", not_after="2027-01-01T00:00:00Z",
        is_ca=False, path_length=None, key_type="RSA", key_size=2048,
        signature_algorithm="sha256WithRSAEncryption", signature_hash="SHA-256",
        sans_dns=["example.test"], sans_ip=[], sans_other=[], has_san_extension=True,
        common_name="wrong.test", eku_server_auth=True, validity_days=365,
    )
    data.update(overrides)
    return CertificateRecord(**data)


def test_hostname_wildcard_only_leftmost():
    r = record(sans_dns=["*.example.test"])
    assert match_hostname(r, "api.example.test")[0]
    assert not match_hostname(r, "deep.api.example.test")[0]
    assert not match_hostname(r, "example.test")[0]


def test_hostname_uses_san_before_cn():
    r = record(sans_dns=["san.example.test"], common_name="cn.example.test")
    assert match_hostname(r, "san.example.test")[0]
    assert not match_hostname(r, "cn.example.test")[0]


def test_weak_hash_is_blocking():
    findings = check_algorithm(record(signature_hash="SHA-1"), {})
    assert any(f.rule_id == "ALG-001" and f.severity == Severity.CRITICAL for f in findings)


def test_parser_fixture():
    r = parse_file(Path(__file__).resolve().parents[1] / "data" / "fixtures" / "valid.pem")
    assert r.key_type == "RSA"
    assert r.key_size == 2048
    assert "valid.test" in r.sans_dns
