"""Kiểm thử các hàm dựng bảng của GUI benchmark. Không mở cửa sổ."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import gui


@pytest.fixture(scope="module")
def data():
    path = gui.latest_summary()
    if path is None:
        pytest.skip("Chưa có lần chạy nào trong project-benchmark/runs")
    return gui.load_summary(path)


def test_latest_summary_points_to_a_run():
    path = gui.latest_summary()
    assert path is not None and path.name == "summary.json"
    assert path.parent.parent == gui.RUNS


def test_overview_and_perf_rows(data):
    overview = gui.overview_rows(data)
    assert len(overview) == 8
    assert overview[0][0] == "Hệ số tốc độ X.509"
    assert overview[0][1].endswith("×")
    perf = gui.perf_rows(data)
    assert len(perf) == len(data["x509"]["stats"]) + len(data["ct"]["stats"])
    assert {row[0] for row in perf} == {"X.509", "CT"}


def test_pair_rows_match_round_counts(data):
    rows = gui.pair_rows(data)
    assert len(rows) == data["config"]["runs"]
    assert rows[0][0] == "1"
    assert rows[-1][3].endswith("×")


def test_metrics_rows_cover_every_variant(data):
    for dataset in ("original", "extended"):
        rows = gui.metrics_rows(data, dataset)
        assert len(rows) == len(data[dataset]["metrics"])
        assert rows[0][0].startswith("B0")


def test_case_filters(data):
    total = len(data["extended"]["rows"])
    assert len(gui.case_rows(data, "extended", "V2", "all", "")) == total
    delta = gui.case_rows(data, "extended", "V2", "delta", "")
    assert len(delta) == 20
    assert all(row[4] != row[6] for row in delta)
    assert gui.case_rows(data, "extended", "V3", "miss", "") == []
    kinds = gui.kind_choices(data, "extended")
    assert len(kinds) == 20
    one = gui.case_rows(data, "extended", "V2", "all", kinds[0][0])
    assert len(one) == 10


def test_paper_tables(data):
    tables = gui.paper_tables(data)
    assert len(tables["vote"]) == 2
    assert len(tables["numbers"]) == 12
    assert len(tables["figures"]) == 3
    assert tables["vote"][0][1] == str(data["evidence"]["ballot"]["issuers"]["yes"])


def test_duration_count_matches_benchmark(data):
    assert gui.duration_count(data, 825) == (10, 190)
    assert gui.duration_count(data, 398) == (20, 190)


def test_month_edges_and_coverage(data):
    edges = gui.month_edges("2026-01", "2028-01")
    assert len(edges) == 25
    assert edges[0] == "2026-01-01T00:00:00Z"
    assert edges[-1] == "2028-01-01T00:00:00Z"
    states = ("usable", "qualified", "readonly")
    rows = gui.coverage_by_month(data, 3, states)
    assert len(rows) == 24
    assert rows[0]["month"] == "2026-01" and rows[0]["operators"] == 2
    summary = gui.coverage_summary(rows, 3)
    assert summary["meeting"] == 18 and summary["below"] == 6
    assert summary["score"] == pytest.approx(0.75)
    assert gui.coverage_summary(gui.coverage_by_month(data, 2, states), 2)["meeting"] == 24


def test_coverage_respects_state_filter(data):
    only_usable = gui.coverage_by_month(data, 3, ("usable",))
    assert len(only_usable) == 24
    assert all(row["operators"] <= 11 for row in only_usable)
    assert gui.coverage_by_month(data, 3, ()) == [
        {"month": row["month"], "entries": 0, "operators": 0, "names": [], "meets": False}
        for row in only_usable
    ]


def test_formatting_helpers():
    assert gui.fmt(None) == "—"
    assert gui.fmt(20640) == "20.640"
    assert gui.pct(110 / 130, 2) == "84.62%"
    assert gui.speed({"speedup": 1.3338}) == "1.33×"
