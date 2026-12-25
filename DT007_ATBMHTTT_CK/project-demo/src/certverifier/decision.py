"""Verdict precedence và orchestration."""
from __future__ import annotations

from datetime import datetime, timezone

from .chain import build_chain
from .hostname import match_hostname
from .models import (
    BLOCKING_SEVERITIES,
    ChainResult,
    Finding,
    Report,
    Severity,
    Verdict,
)
from .parse_x509 import load_certificate, parse_certificate, parse_with_certificate
from .policy import evaluate_policy


def decide(findings: list[Finding], chain: ChainResult | None = None) -> Verdict:
    if any(f.category == "input" for f in findings):
        return Verdict.ERROR
    if any(f.severity in BLOCKING_SEVERITIES for f in findings):
        return Verdict.FAIL
    if chain is not None and not chain.complete:
        return Verdict.INDETERMINATE
    return Verdict.PASS


def evaluate(
    leaf_bytes: bytes,
    *,
    intermediates=None,
    trust_anchors=None,
    hostname: str | None = None,
    policy: dict | None = None,
    policy_name: str = "",
    policy_sha256: str = "",
    now=None,
    optimized: bool = True,
) -> Report:
    """Evaluate leaf offline. Missing trust anchors emit CHAIN-000 (HIGH) -> FAIL."""
    started = datetime.now(timezone.utc)
    findings: list[Finding] = []
    try:
        if optimized:
            leaf, leaf_cert = parse_with_certificate(leaf_bytes)
        else:  # V2, luồng gốc của dự án
            leaf = parse_certificate(leaf_bytes)
            leaf_cert = load_certificate(leaf_bytes)
    except Exception as exc:
        findings.append(Finding(
            rule_id="INPUT-001", category="input", severity=Severity.CRITICAL,
            message="Không parse được leaf certificate", evidence=str(exc),
            remediation="Cung cấp PEM/DER certificate hợp lệ", source="input",
        ))
        return Report(Verdict.ERROR, findings, policy_name=policy_name, policy_sha256=policy_sha256,
                      input_error=str(exc))

    now = now or datetime.now(timezone.utc)
    findings.extend(evaluate_policy(leaf, policy or {}, now))

    chain = None
    if trust_anchors is not None:
        chain = build_chain(
            leaf_cert, intermediates or [], trust_anchors,
            optimized=optimized,
            intermediate_time=now if (policy or {}).get("check_intermediate_validity") else None,
        )
        findings.extend(chain.findings)
    else:
        findings.append(Finding(
            rule_id="CHAIN-000", category="chain", severity=Severity.HIGH,
            message="Chưa cung cấp trust anchor; không thể kết luận trust",
            evidence="trust_anchors=[]", remediation="Cung cấp trust store/anchor tường minh",
            source="RFC 5280 §6",
        ))

    if hostname:
        ok, evidence = match_hostname(leaf, hostname)
        if not ok:
            findings.append(Finding(
                rule_id="HOST-001", category="hostname", severity=Severity.HIGH,
                message="Hostname không khớp certificate", evidence=evidence,
                remediation="Dùng certificate có SAN phù hợp hostname",
                source="RFC 6125 §6",
            ))
    verdict = decide(findings, chain)
    elapsed = (datetime.now(timezone.utc) - started).total_seconds() * 1000
    return Report(verdict, findings, certificate=leaf, chain=chain,
                  policy_name=policy_name, policy_sha256=policy_sha256,
                  hostname=hostname, evaluated_at=started.strftime("%Y-%m-%dT%H:%M:%SZ"),
                  runtime_ms=elapsed)
