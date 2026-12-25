"""Kiểm thử chức năng mới. Không có yêu cầu thời gian tuyệt đối hoặc tốc độ tối thiểu."""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import bench
import evidence
import run
from ctgov import core
from evidence import DATA, load


@pytest.fixture(scope="module")
def cases():
    return bench.prepare(bench.lab_cases(DATA / "lab200.json"))


@pytest.fixture(scope="module")
def snapshot():
    return evidence.verified_snapshot()[0]


def test_sc22_official_counts_and_paper():
    report = evidence.paper_evidence()["result"]
    assert report["vote_match"] and report["sample_match"] and report["table_match"]
    assert report["issuer_pct"] == pytest.approx(1100 / 31)
    assert report["consumer_pct"] == 100 and not report["passed"]
    assert report["quorum"] and report["table_total"] == 186


def test_reject_inconsistent_ballot():
    b = load(DATA / "sc22.json")
    b["issuers"]["abstain"] = 0
    with pytest.raises(ValueError):
        evidence.compare(load(DATA / "paper.json"), b)


def test_detect_modified_table():
    p = load(DATA / "paper.json")
    p["table2"]["neither"] = 1
    assert not evidence.compare(p, load(DATA / "sc22.json"))["table_match"]


def test_distributed_data_contains_no_private_key(cases):
    assert len(cases) == 200
    assert sum(c["expected"] == "ERROR" for c in cases) == 10
    assert len({c["leaf"] for c in cases}) == 200
    assert b"PRIVATE KEY" not in (DATA / "lab200.json").read_bytes()


def test_original_case_history_agrees():
    result, _ = bench.quality(bench.prepare(bench.original_cases()), bench.profiles())
    history = bench.historical_check(result)
    assert history["labels_identical"] and history["count"] == 108 and not history["mismatches"]
    assert result["metrics"]["B0"]["recall"] == .1
    assert result["metrics"]["V2"]["matches"] == 12


def test_equivalence_errors_and_rules(cases):
    quality, ref = bench.quality(cases, bench.profiles())
    assert len(ref) == 200
    assert quality["metrics"]["V2"] == quality["metrics"]["OPT"]
    assert quality["metrics"]["V2"]["fn"] == 20
    assert quality["metrics"]["V3"]["matches"] == 200
    for c in quality["rows"]:
        result = c["results"]["V3"]
        assert result["verdict"] == c["expected"]
        assert result["rules"] == ([c["rule"]] if c["rule"] else [])


def test_stop_if_results_diverge(cases, monkeypatch):
    fn = bench.run_case
    def changed(item, k, policies):
        val = fn(item, k, policies)
        if k == "OPT":
            val.policy_name = "unexpected"
        return val
    monkeypatch.setattr(bench, "run_case", changed)
    with pytest.raises(ValueError, match="Khác kết quả"):
        bench.quality(cases[:1], bench.profiles())


def test_days_policy_changes_warning_count(cases):
    r = bench.duration_experiment(cases, bench.profiles(), 825)
    assert r["825"]["warnings"] == 10 and r["398"]["warnings"] == 20
    assert r["825"]["parsed"] == r["398"]["parsed"] == 190


def test_ct_metrics_match_slide_and_intersection(snapshot):
    r = core.analyze(snapshot, bench.START, bench.END)
    old = load(DATA / "ct-original.json")
    assert all(r[k] == old[k] for k in r if k != "mmd_any_overlap")
    assert r["mmd_risk"]["share_slow_pct"] == 38.3
    assert r["mmd_any_overlap"]["share_slow_pct"] == 35.9
    assert r["mmd_any_overlap"]["active_entries_in_window"] == 64
    assert r["coverage"]["coverage_score"] == .75


@pytest.mark.parametrize("start,end", [("2026-01","2026-02"),("2027-12","2028-01"),
                                      ("2024-02","2024-04"),("2024-01","2032-01")])
def test_timeline_equivalence(snapshot, start, end):
    assert core.analyze(snapshot, start, end) == core.analyze(snapshot, start, end, optimized=False)


def test_month_boundaries():
    def item(num, start, end, state="usable"):
        return dict(log_id=str(num), name="fixture", mmd=86400, state={state:dict(timestamp=start)},
                    temporal_interval=dict(start_inclusive=start,end_exclusive=end))
    left,mid,right="2026-12-01T00:00:00Z","2026-12-16T00:00:00Z","2027-01-01T00:00:00Z"
    snap=dict(operators=[dict(name="lab",logs=[item(1,left,right),item(2,mid,right),
                                                item(3,left,right,"retired"),item(4,right,"2027-03-01T00:00:00Z")])])
    result = core.analyze(snap, "2026-12", "2027-01")
    assert result["timeline"][0]["entries"] == 1
    assert result["mmd_risk"]["active_entries_in_window"] == 1
    assert result["mmd_any_overlap"]["active_entries_in_window"] == 2


def test_robust_pairing_and_slowdown():
    s=bench.paired([1,2,3,4],[2,4,6,8],23)
    assert s["speedup"] == .5 and s["wins"] == 0 and s["reduction_pct"] == -100
    assert s["low"] == s["high"] == .5


def test_smaller_run_count_or_odd_number_rejected():
    for count in (2, 3, 7):
        with pytest.raises(ValueError):
            run.execute(count, 42, DATA / "lab200.json")


def test_report_embedding_is_safe():
    html=run.render({"x":"</script><script>alert(1)</script>"}, "%%DATA%%")
    assert "<" not in html
    assert json.loads(html)["x"].startswith("</script>")


def test_openssl_skip(cases, monkeypatch):
    monkeypatch.setattr(bench.shutil, "which", lambda _: None)
    assert bench.openssl_check(cases)["status"] == "SKIP"


def test_distinct_brands_paper_figures():
    result = evidence.paper_evidence()["figure_results"]
    assert result['stores'] == {"Apple": 71, "Microsoft": 105, "Mozilla": 63}
    assert result['union'] == 117 and result['common'] == 52
    assert result['desktop_top3'] == 87.4 and result['mobile_top2'] == 90
    assert result['growth_points'] == {"Google_traffic":47,"Firefox_page_loads":52}


def test_bad_transcription_fails():
    inputs = load(DATA / "paper_figures.json")
    inputs["figure_11_page_13"]["Microsoft"] += 1
    with pytest.raises(ValueError,match="Hình 11"):
        evidence.check_figures(inputs)


def test_validity_interval_bounds(cases):
    from datetime import timedelta
    from certverifier.parse_x509 import load_certificate, parse_certificate
    from certverifier.policy import check_validity
    c = next(a for a in cases if a["id"] == "rsa-01")
    leaf, record = load_certificate(c["leaf"]), parse_certificate(c["leaf"])
    for edge in (leaf.not_valid_before_utc, leaf.not_valid_after_utc):
        assert not any(x.blocking for x in check_validity(record, edge))
    assert check_validity(record, leaf.not_valid_after_utc + timedelta(seconds=1))[0].rule_id == "TIME-002"
    assert check_validity(record, leaf.not_valid_before_utc - timedelta(seconds=1))[0].rule_id == "TIME-001"


def test_policy_subday_boundary(cases):
    from certverifier.parse_x509 import parse_certificate
    from certverifier.policy import check_profile
    leaf = parse_certificate(next(a for a in cases if a["id"]=="boundary-01")["leaf"])
    assert not [f for f in check_profile(leaf,{}) if f.rule_id=="PROF-001"]
    leaf.validity_days += 1/86400
    assert [f for f in check_profile(leaf,{}) if f.rule_id=="PROF-001"]


def test_v3_demo_reports_agree_with_labels(cases):
    from certverifier.report import report_html,report_json
    policies=bench.profiles()
    for name,code in [('expiredca-01','CHAIN-006'),('futureca-01','CHAIN-007')]:
        c=next(a for a in cases if a['id']==name)
        assert bench.run_case(c,'V2',policies).verdict.value=='PASS'
        result=bench.run_case(c,'V3',policies)
        assert result.verdict.value=='FAIL' and code in report_html(result)
        assert json.loads(report_json(result))['findings'][0]['rule_id']==code
