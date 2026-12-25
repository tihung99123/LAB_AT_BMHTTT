"""Kiểu dữ liệu dùng chung: verdict, severity, finding, record, report."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Verdict(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    INDETERMINATE = "INDETERMINATE"
    ERROR = "ERROR"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


# Thứ tự ưu tiên chỉ dùng cho summary; không xóa finding khác (docs/04 §6).
SEVERITY_RANK = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}

BLOCKING_SEVERITIES = {Severity.CRITICAL, Severity.HIGH}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    category: str
    severity: Severity
    message: str
    evidence: str = ""
    remediation: str = ""
    source: str = ""

    @property
    def blocking(self) -> bool:
        return self.severity in BLOCKING_SEVERITIES

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "category": self.category,
            "severity": self.severity.value,
            "blocking": self.blocking,
            "message": self.message,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "source": self.source,
        }


@dataclass
class CertificateRecord:
    subject: str
    issuer: str
    serial_hex: str
    fingerprint_sha256: str
    not_before: str
    not_after: str
    is_ca: bool
    path_length: int | None
    key_type: str
    key_size: int | None
    signature_algorithm: str
    signature_hash: str | None
    sans_dns: list[str] = field(default_factory=list)
    sans_ip: list[str] = field(default_factory=list)
    sans_other: list[str] = field(default_factory=list)
    has_san_extension: bool = False
    common_name: str | None = None
    eku_server_auth: bool = False
    validity_days: int | float = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "subject": self.subject,
            "issuer": self.issuer,
            "common_name": self.common_name,
            "serial_hex": self.serial_hex,
            "fingerprint_sha256": self.fingerprint_sha256,
            "not_before": self.not_before,
            "not_after": self.not_after,
            "validity_days": self.validity_days,
            "is_ca": self.is_ca,
            "path_length": self.path_length,
            "key_type": self.key_type,
            "key_size": self.key_size,
            "signature_algorithm": self.signature_algorithm,
            "signature_hash": self.signature_hash,
            "has_san_extension": self.has_san_extension,
            "sans_dns": self.sans_dns,
            "sans_ip": self.sans_ip,
            "sans_other": self.sans_other,
            "eku_server_auth": self.eku_server_auth,
        }


@dataclass
class ChainNode:
    subject: str
    fingerprint_sha256: str
    is_ca: bool
    trusted: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "subject": self.subject,
            "fingerprint_sha256": self.fingerprint_sha256,
            "is_ca": self.is_ca,
            "trusted": self.trusted,
        }


@dataclass
class ChainResult:
    nodes: list[ChainNode] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    complete: bool = False
    reason: str = ""


@dataclass
class Report:
    verdict: Verdict
    findings: list[Finding]
    certificate: CertificateRecord | None = None
    chain: ChainResult | None = None
    policy_name: str = ""
    policy_sha256: str = ""
    hostname: str | None = None
    evaluated_at: str = ""
    runtime_ms: float = 0.0
    provenance: dict[str, Any] = field(default_factory=dict)
    input_error: str = ""

    def sorted_findings(self) -> list[Finding]:
        return sorted(
            self.findings,
            key=lambda f: (SEVERITY_RANK[f.severity], f.category, f.rule_id),
        )

    def summary(self) -> dict[str, int]:
        counts: dict[str, int] = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict.value,
            "policy_name": self.policy_name,
            "policy_sha256": self.policy_sha256,
            "hostname": self.hostname,
            "evaluated_at": self.evaluated_at,
            "runtime_ms": round(self.runtime_ms, 3),
            "severity_counts": self.summary(),
            "certificate": self.certificate.to_dict() if self.certificate else None,
            "chain": {
                "complete": self.chain.complete,
                "reason": self.chain.reason,
                "nodes": [n.to_dict() for n in self.chain.nodes],
            }
            if self.chain
            else None,
            "findings": [f.to_dict() for f in self.sorted_findings()],
            "provenance": self.provenance,
            "input_error": self.input_error,
        }
