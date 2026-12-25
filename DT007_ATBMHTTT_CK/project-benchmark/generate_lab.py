"""Phát hành ca thử nội bộ cho DT007. Chỉ ghi dữ liệu công khai, không lưu khóa bí mật."""
import argparse
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

NOW = datetime(2026, 12, 6, tzinfo=timezone.utc)
# Nhãn được khai báo trước, độc lập với mã verifier. None = PASS không cảnh báo.
SCENARIOS = [
    ("rsa", "RSA 2048 hợp lệ", "PASS", None),
    ("ec", "EC P-256 hợp lệ", "PASS", None),
    ("wild", "Wildcard khớp một cấp", "PASS", None),
    ("boundary", "Đúng 398 ngày", "PASS", None),
    ("long", "Thời hạn 700 ngày", "PASS", "PROF-001"),
    ("verylong", "Thời hạn 900 ngày", "PASS", "PROF-001"),
    ("eku", "Thiếu EKU serverAuth", "PASS", "PROF-003"),
    ("expired", "Leaf hết hạn", "FAIL", "TIME-002"),
    ("future", "Leaf chưa có hiệu lực", "FAIL", "TIME-001"),
    ("hostname", "Tên máy chủ không khớp", "FAIL", "HOST-001"),
    ("deep", "Wildcard vượt một cấp", "FAIL", "HOST-001"),
    ("nosan", "Thiếu SAN", "FAIL", "PROF-002"),
    ("weak", "Khóa RSA 1024 bit", "FAIL", "ALG-002"),
    ("nonca", "Issuer thiếu CA=TRUE", "FAIL", "CHAIN-003"),
    ("nointer", "Thiếu CA trung gian", "FAIL", "CHAIN-001"),
    ("signature", "Sai chữ ký của leaf", "FAIL", "CHAIN-002"),
    ("noanchor", "Thiếu điểm tin cậy", "FAIL", "CHAIN-000"),
    ("expiredca", "CA trung gian hết hạn", "FAIL", "CHAIN-006"),
    ("futureca", "CA trung gian chưa có hiệu lực", "FAIL", "CHAIN-007"),
    ("parse", "Đầu vào hỏng", "ERROR", "INPUT-001"),
]


def ec_key():
    return ec.generate_private_key(ec.SECP256R1())


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def issue(cn, public, issuer, signer, *, ca=False, start=-1, days=90, sans=(), eku=True):
    builder = (x509.CertificateBuilder().subject_name(name(cn)).issuer_name(issuer)
               .public_key(public).serial_number(x509.random_serial_number())
               .not_valid_before(NOW + timedelta(days=start))
               .not_valid_after(NOW + timedelta(days=start + days))
               .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if sans:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), False)
    if not ca and eku:
        builder = builder.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
    return builder.sign(signer, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode("ascii")


def generate():
    root_key = rsa.generate_private_key(65537, 2048)
    root_dn = name("DT007 Lab Root")
    certs = {"root": issue("DT007 Lab Root", root_key.public_key(), root_dn, root_key,
                           ca=True, start=-1000, days=4000)}
    issuers = {}
    for stem, start, days in [("normal", -300, 2000), ("expiredca", -100, 99),
                               ("futureca", 10, 2000), ("nonca", -100, 2000)]:
        key = rsa.generate_private_key(65537, 2048)
        cn = "DT007 Lab " + stem
        issuers[stem] = (name(cn), key)
        certs[stem] = issue(cn, key.public_key(), root_dn, root_key, ca=stem != "nonca",
                            start=start, days=days)
    cases = []
    for kind, title, expected, rule in SCENARIOS:
        for n in range(1, 11):
            cid = f"{kind}-{n:02d}"
            dns = f"{cid}.dt007.test"
            host, sans = dns, [dns]
            if kind in ("wild", "deep"):
                sans = ["*." + dns]
                host = ("app." if kind == "wild" else "app.vn.") + dns
            if kind == "hostname":
                host = "other." + dns
            if kind == "nosan":
                sans = []
            stem = kind if kind in issuers else "normal"
            issuer, signer = issuers[stem]
            if kind == "signature":
                signer = issuers["nonca"][1]
            if kind == "parse":
                leaf = f"Invalid DT007 lab input {cid}"
            else:
                key = (rsa.generate_private_key(65537, 1024 if kind == "weak" else 2048)
                       if kind in ("weak", "rsa") else ec_key())
                leaf = issue(dns, key.public_key(), issuer, signer,
                             start={"expired": -100, "future": 10}.get(kind, -1),
                             days={"long": 700, "verylong": 900, "boundary": 398}.get(kind, 90),
                             sans=sans, eku=kind != "eku")
            cases.append(dict(id=cid, kind=kind, title=title, expected=expected, rule=rule, leaf=leaf,
                              hostname=host, inter=None if kind == "nointer" else stem,
                              root=None if kind == "noanchor" else "root"))
    return {"at": NOW.isoformat(), "public": certs, "cases": cases}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("output", type=Path, help="Đường dẫn tệp mới. Không ghi đè.")
    out = p.parse_args().output
    with out.open("x", encoding="utf-8", newline="\n") as f:
        json.dump(generate(), f, indent=2, ensure_ascii=False)
