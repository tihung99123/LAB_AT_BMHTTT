"""Test end-to-end: mọi fixture phải cho verdict khớp nhãn trong labels.json."""
import json
import pathlib
from datetime import datetime, timezone

import pytest

from certverifier.decision import evaluate
from certverifier.parse_x509 import load_pem_certificates
from certverifier.policy import load_policy

FIX = pathlib.Path(__file__).resolve().parents[1] / "data" / "fixtures"
CFG = pathlib.Path(__file__).resolve().parents[1] / "configs"
NOW = datetime(2026, 12, 6, tzinfo=timezone.utc)
LABELS = json.loads((FIX / "labels.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("filename", sorted(LABELS))
def test_fixture_matches_label(filename):
    label = LABELS[filename]
    leaf = (FIX / filename).read_bytes()

    chain_file = label.get("chain", "chain_valid.pem")
    trust_file = label.get("trust", "trust_root.pem")
    intermediates = load_pem_certificates((FIX / chain_file).read_bytes())
    anchors = load_pem_certificates((FIX / trust_file).read_bytes())

    if filename == "malformed.pem":
        report = evaluate(leaf, policy={}, now=NOW)
        assert report.verdict.value == label["verdict"]
        return

    policy_file = "strict-2026.yaml" if "strict_verdict" in label else "baseline.yaml"
    policy, name, sha = load_policy(CFG / policy_file)
    report = evaluate(
        leaf,
        intermediates=intermediates,
        trust_anchors=anchors,
        hostname=label.get("hostname"),
        policy=policy,
        policy_name=name,
        policy_sha256=sha,
        now=NOW,
    )

    expected = label.get("strict_verdict", label["verdict"])
    assert report.verdict.value == expected, (
        f"{filename}: got {report.verdict.value}, want {expected}, "
        f"rules={[f.rule_id for f in report.findings]}"
    )

    expected_rules = [r for r in label.get("faults", []) if not r.endswith("-strict-only")]
    produced = {f.rule_id for f in report.findings}
    for rule in expected_rules:
        assert rule in produced, f"{filename}: missing rule {rule}, got {sorted(produced)}"
