"""Sinh bộ fixture có nhãn để test verifier. Không dùng khóa thật.

Chạy:  python scripts/prepare_fixtures.py
Kết quả: data/fixtures/*.pem + data/fixtures/labels.json
"""
from __future__ import annotations

import json
import pathlib
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

OUT = pathlib.Path(__file__).resolve().parents[1] / "data" / "fixtures"
NOW = datetime(2026, 12, 6, tzinfo=timezone.utc)


def name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def self_signed(cn: str, key, *, ca: bool, days: int = 365, path_length: int | None = None):
    builder = (
        x509.CertificateBuilder()
        .subject_name(name(cn))
        .issuer_name(name(cn))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - timedelta(days=1))
        .not_valid_after(NOW + timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=path_length), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
    )
    if ca:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
    return builder.sign(key, hashes.SHA256())


def issued(
    cn: str,
    key,
    issuer_cert: x509.Certificate,
    issuer_key,
    *,
    sans: list[str] | None = None,
    days: int = 90,
    not_before: datetime | None = None,
    hash_alg=hashes.SHA256(),
    eku_server_auth: bool = True,
    include_san: bool = True,
    include_bc: bool = True,
    allow_future: bool = False,
):
    nb = not_before or (NOW - timedelta(days=1))
    if not allow_future and nb > NOW:
        nb = NOW - timedelta(seconds=1)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name(cn))
        .issuer_name(issuer_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(nb)
        .not_valid_after(nb + timedelta(days=days))
    )
    if include_san and sans:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False
        )
    if include_bc:
        builder = builder.add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    if eku_server_auth:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
    return builder.sign(issuer_key, hash_alg)


def write(cert: x509.Certificate, filename: str) -> None:
    (OUT / filename).write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    labels: dict[str, dict] = {}

    # --- CA lab ---
    root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    root = self_signed("Lab Root CA", root_key, ca=True, days=3650, path_length=1)
    write(root, "root_ca.pem")

    inter_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    intermediate = issued("Lab Intermediate CA", inter_key, root, root_key, days=1825, include_san=False)
    intermediate = (
        x509.CertificateBuilder()
        .subject_name(name("Lab Intermediate CA"))
        .issuer_name(root.subject)
        .public_key(inter_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - timedelta(days=1))
        .not_valid_after(NOW + timedelta(days=1825))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(root_key, hashes.SHA256())
    )
    write(intermediate, "intermediate_ca.pem")
    (OUT / "chain_valid.pem").write_bytes(
        intermediate.public_bytes(serialization.Encoding.PEM)
    )
    (OUT / "trust_root.pem").write_bytes(root.public_bytes(serialization.Encoding.PEM))

    # 1. valid
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    write(issued("valid.test", k, intermediate, inter_key, sans=["valid.test", "www.valid.test"]), "valid.pem")
    labels["valid.pem"] = {"verdict": "PASS", "hostname": "valid.test", "faults": []}

    # 2. expired
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    write(issued("expired.test", k, intermediate, inter_key, sans=["expired.test"],
                 not_before=NOW - timedelta(days=400), days=30), "expired.pem")
    labels["expired.pem"] = {"verdict": "FAIL", "hostname": "expired.test", "faults": ["TIME-002"]}

    # 3. not yet valid
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    write(issued("future.test", k, intermediate, inter_key, sans=["future.test"],
                 not_before=NOW + timedelta(days=30), days=90, allow_future=True), "not_yet_valid.pem")
    labels["not_yet_valid.pem"] = {"verdict": "FAIL", "hostname": "future.test", "faults": ["TIME-001"]}

    # 4. wrong hostname
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    write(issued("other.test", k, intermediate, inter_key, sans=["other.test"]), "wrong_hostname.pem")
    labels["wrong_hostname.pem"] = {"verdict": "FAIL", "hostname": "valid.test", "faults": ["HOST-001"]}

    # 5. missing SAN
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    write(issued("nosan.test", k, intermediate, inter_key, sans=None, include_san=False), "missing_san.pem")
    labels["missing_san.pem"] = {"verdict": "FAIL", "hostname": "nosan.test", "faults": ["PROF-002"]}

    # 6. RSA 1024
    k = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    write(issued("weak-rsa.test", k, intermediate, inter_key, sans=["weak-rsa.test"]), "rsa_1024.pem")
    labels["rsa_1024.pem"] = {"verdict": "FAIL", "hostname": "weak-rsa.test", "faults": ["ALG-002"]}

    # 7. leaf is actually a CA (PROF-004)
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    write(self_signed("leaf-as-ca.test", k, ca=True, days=365), "leaf_is_ca.pem")
    labels["leaf_is_ca.pem"] = {"verdict": "FAIL", "hostname": None, "faults": ["PROF-004"],
                                "note": "ALG-001 (SHA-1) không sinh được fixture vì cryptography>=51 từ chối ký SHA-1; "
                                        "rule này được test ở mức unit trên CertificateRecord."}

    # 8. broken chain (issuer mismatch)
    rogue_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rogue = self_signed("Rogue CA", rogue_key, ca=True, days=365)
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    write(issued("broken.test", k, rogue, rogue_key, sans=["broken.test"]), "broken_chain.pem")
    labels["broken_chain.pem"] = {"verdict": "FAIL", "hostname": "broken.test", "faults": ["CHAIN-001"]}

    # 9. non-CA intermediate (leaf-signed parent)
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    not_ca = issued("Not A CA", leaf_key, intermediate, inter_key, sans=None, include_san=False)
    (OUT / "non_ca_intermediate.pem").write_bytes(not_ca.public_bytes(serialization.Encoding.PEM))
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    child = issued("child.test", k, not_ca, leaf_key, sans=["child.test"])
    write(child, "non_ca_child.pem")
    labels["non_ca_child.pem"] = {
        "verdict": "FAIL", "hostname": "child.test", "faults": ["CHAIN-003"],
        "chain": "non_ca_intermediate.pem",
    }

    # 10. pathlen violation
    pl_root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pl_root = self_signed("Pathlen Root", pl_root_key, ca=True, days=3650, path_length=0)
    mid_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    mid = (
        x509.CertificateBuilder()
        .subject_name(name("Pathlen Mid"))
        .issuer_name(pl_root.subject)
        .public_key(mid_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - timedelta(days=1))
        .not_valid_after(NOW + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(pl_root_key, hashes.SHA256())
    )
    (OUT / "pathlen_chain.pem").write_bytes(mid.public_bytes(serialization.Encoding.PEM))
    (OUT / "pathlen_trust.pem").write_bytes(pl_root.public_bytes(serialization.Encoding.PEM))
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    write(issued("pathlen.test", k, mid, mid_key, sans=["pathlen.test"]), "pathlen_violation.pem")
    labels["pathlen_violation.pem"] = {
        "verdict": "FAIL", "hostname": "pathlen.test", "faults": ["CHAIN-004"],
        "chain": "pathlen_chain.pem", "trust": "pathlen_trust.pem",
    }

    # 11. malformed
    (OUT / "malformed.pem").write_text("-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n",
                                       encoding="utf-8")
    labels["malformed.pem"] = {"verdict": "ERROR", "hostname": None, "faults": ["INPUT-001"]}

    # 12. long validity (strict only)
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    write(issued("longvalid.test", k, intermediate, inter_key, sans=["longvalid.test"], days=700),
          "long_validity.pem")
    labels["long_validity.pem"] = {
        "verdict": "PASS", "strict_verdict": "PASS",
        "hostname": "longvalid.test",
        "faults": ["PROF-001-strict-only"],
        "note": "STRICT chỉ thêm finding MEDIUM (cảnh báo), không lật verdict — đúng thiết kế docs/06.",
    }

    (OUT / "labels.json").write_text(
        json.dumps(labels, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(f"fixtures: {len(labels)} cases -> {OUT}")


if __name__ == "__main__":
    main()
