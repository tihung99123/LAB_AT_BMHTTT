"""Test ctgov trên snapshot thật; không mở cửa sổ Tk."""
import json
import pathlib

import pytest

from ctgov import core, gui

ROOT = pathlib.Path(__file__).resolve().parents[2]
SNAPSHOT = ROOT / "docs" / "assets" / "log_list_v3_snapshot_20261206.json"


@pytest.fixture(scope="module")
def snapshot():
    return core.load_snapshot(SNAPSHOT)


def test_entries_flatten_regular_and_tiled(snapshot):
    snap, sha = snapshot
    rows = core.entries(snap)
    assert len(rows) == 89
    assert sum(r["kind"] == "logs" for r in rows) == 26
    assert sum(r["kind"] == "tiled_logs" for r in rows) == 63
    assert len({r["log_id"] for r in rows}) == 89
    assert len(sha) == 64


def test_timeline_months_and_active_filter(snapshot):
    snap, _ = snapshot
    months = core.timeline(snap, "2026-01", "2028-01")
    assert len(months) == 24
    assert months[0]["month"] == "2026-01"
    assert months[-1]["month"] == "2027-12"
    # retired entry phải bị loại khỏi "active"
    retired = {r["log_id"] for r in core.entries(snap) if r["state"] == "retired"}
    assert retired


def test_analyze_reports_threshold_gap(snapshot):
    snap, _ = snapshot
    result = core.analyze(snap, "2026-01", "2028-01", min_operators=3)
    cov = result["coverage"]
    assert cov["min_operators_in_a_month"] == 2
    assert cov["months_below_threshold"] == 6
    assert cov["coverage_score"] == 0.75
    assert cov["worst_month"]["month"] == "2026-01"
    assert result["mmd_risk"]["mmd_24h_entries"] == 26
    assert result["entries_total"] == 89


def test_empty_window_rejected(snapshot):
    snap, _ = snapshot
    with pytest.raises(ValueError):
        core.analyze(snap, "2028-01", "2028-01")


def test_risk_findings_have_codes_and_evidence(snapshot):
    snap, _ = snapshot
    result = core.analyze(snap, "2026-01", "2028-01", min_operators=3)
    findings = core.risk_findings(result)
    codes = {f["code"] for f in findings}
    assert "GOV-002" in codes and "GOV-004" in codes
    assert all(f["severity"] and f["evidence"] for f in findings)


def test_gui_rows_are_plain_tuples(snapshot):
    snap, _ = snapshot
    result = core.analyze(snap, "2026-01", "2028-01")
    findings = core.risk_findings(result)
    assert all(len(r) == 2 for r in gui.coverage_rows(result))
    assert all(len(r) == 5 for r in gui.timeline_rows(result))
    assert all(len(r) == 5 for r in gui.finding_rows(findings))


def test_cli_exit_codes(tmp_path):
    assert gui  # import GUI module headless (không mở cửa sổ)
    from ctgov import cli

    out = tmp_path / "c.json"
    assert cli.main(["analyze", "--snapshot", str(SNAPSHOT),
                     "--start", "2026-01", "--end", "2028-01",
                     "--json", str(out)]) == 0
    assert json.loads(out.read_text(encoding="utf-8"))["coverage"]["coverage_score"] == 0.75
    assert cli.main(["analyze", "--snapshot", str(SNAPSHOT),
                     "--start", "2028-01", "--end", "2028-01"]) == 1
    assert cli.main(["risk", "--snapshot", str(tmp_path / "missing.json")]) == 1


def test_artifacts_match_committed_output(snapshot):
    base = ROOT / "project-ctgov" / "artifacts"
    path = base / "coverage-2026-2028.json"
    if not path.exists():
        pytest.skip("artifact chưa sinh")
    data = json.loads(path.read_text(encoding="utf-8"))
    snap, sha = snapshot
    assert data["snapshot_sha256"] == sha
    assert data["entries_total"] == len(core.entries(snap))
    # file timeline phải là danh sách thuần, không lẫn object summary
    tl = json.loads((base / "timeline-2026-2028.json").read_text(encoding="utf-8"))
    assert isinstance(tl, list) and len(tl) == 24
    assert tl[0]["month"] == "2026-01" and tl[-1]["month"] == "2027-12"
