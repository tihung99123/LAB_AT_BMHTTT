"""Test phần dữ liệu thuần của GUI (không mở cửa sổ Tk)."""
import json
import pathlib

import pytest

from certverifier import gui

ROOT = pathlib.Path(__file__).resolve().parents[1]


def test_ct_operator_rows_sum_to_snapshot_entries():
    snapshot = json.loads((ROOT.parent / "docs" / "assets" /
                           "log_list_v3_snapshot_20261206.json").read_text(encoding="utf-8"))
    rows = gui.ct_operator_rows(snapshot)
    assert sum(int(r[1]) for r in rows) == 89
    assert len(rows) == 11


def test_metrics_rows_reads_summary():
    path = ROOT / "artifacts" / "summary.json"
    if not path.exists():
        pytest.skip("summary.json chưa được sinh")
    rows = gui.metrics_rows(path)
    assert {r[0] for r in rows} == {"B0", "V1", "V2"}
    assert all(len(r) == 10 for r in rows)


def test_per_class_and_error_rows_read_summary():
    path = ROOT / "artifacts" / "summary.json"
    if not path.exists():
        pytest.skip("summary.json chưa được sinh")
    classes = gui.per_class_rows(path)
    errors = gui.error_rows(path)
    assert {r[0] for r in classes} == {"B0", "V1", "V2"}
    assert any(r[1] == "chain" and r[6] == "1.00" for r in classes if r[0] == "V1")
    assert errors and all(len(r) == 6 for r in errors)
    assert any(r[5].startswith("parse-only") for r in errors)


def test_findings_rows_are_plain_tuples():
    from datetime import datetime, timezone

    from certverifier.decision import evaluate
    from certverifier.parse_x509 import load_pem_certificates

    fix = ROOT / "data" / "fixtures"
    report = evaluate(
        (fix / "expired.pem").read_bytes(),
        intermediates=load_pem_certificates((fix / "chain_valid.pem").read_bytes()),
        trust_anchors=load_pem_certificates((fix / "trust_root.pem").read_bytes()),
        hostname="expired.test",
        policy={},
        now=datetime(2026, 12, 6, tzinfo=timezone.utc),
    )
    rows = gui.findings_rows(report)
    assert rows and all(isinstance(r, tuple) and len(r) == 7 for r in rows)
    assert any("TIME-002" in r[0] for r in rows)
    chain = gui.chain_rows(report)
    assert chain and chain[-1][4] == "yes"  # node cuối là trust anchor


def test_format_verdict_is_string():
    from datetime import datetime, timezone

    from certverifier.decision import evaluate

    fix = ROOT / "data" / "fixtures"
    report = evaluate(
        (fix / "malformed.pem").read_bytes(), policy={},
        now=datetime(2026, 12, 6, tzinfo=timezone.utc),
    )
    assert gui.format_verdict(report) == "ERROR"
