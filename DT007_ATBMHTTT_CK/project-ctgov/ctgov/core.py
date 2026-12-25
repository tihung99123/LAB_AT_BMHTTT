"""Đo tính độc lập vận hành của hạ tầng CT log.

Paper tyaf018 đo *thể chế*: ballot, CA/browser share, HTTPS adoption, mis-issuance.
Nó **không** đo thứ vận hành này: mỗi cửa sổ thời gian có bao nhiêu operator
độc lập cùng phục vụ, và có tháng nào chỉ còn 1 operator hay không.

Bản tối ưu lập chỉ mục các tháng trọn vẹn trong từng khoảng thời gian.
Có thể gọi analyze(..., optimized=False) để đối chiếu với cách quét ban đầu.
"""
from __future__ import annotations

import hashlib
import json
from bisect import bisect_left, bisect_right
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ACTIVE_STATES = {"usable", "qualified", "readonly"}
ISO = "%Y-%m-%dT%H:%M:%SZ"
MMD_24H = 86400
MMD_RISK_THRESHOLD = 3600  # > 1h được coi là chậm theo góc nhìn vận hành


def _dt(value: str) -> datetime:
    return datetime.strptime(value, ISO).replace(tzinfo=timezone.utc)


def _iso(value: datetime) -> str:
    return value.strftime(ISO)


def load_snapshot(path: str | Path) -> tuple[dict, str]:
    """Trả (snapshot, sha256 của đúng bytes đã đọc)."""
    raw = Path(path).read_bytes()
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


def entries(snapshot: dict) -> list[dict]:
    """Chuẩn hoá mọi log entry (regular + tiled) về một dict phẳng."""
    out = []
    for operator in snapshot.get("operators", []):
        for kind in ("logs", "tiled_logs"):
            for log in operator.get(kind, []):
                state = next(iter(log["state"]))
                interval = log["temporal_interval"]
                out.append({
                    "operator": operator["name"],
                    "kind": kind,
                    "name": log["name"],
                    "log_id": log["log_id"],
                    "state": state,
                    "state_timestamp": log["state"][state]["timestamp"],
                    "mmd": log["mmd"],
                    "start": interval["start_inclusive"],
                    "end": interval["end_exclusive"],
                })
    return out


def _months(start: str, end: str):
    """start/end dạng 'YYYY-MM'; end exclusive."""
    year, month = (int(x) for x in start.split("-"))
    end_year, end_month = (int(x) for x in end.split("-"))
    while (year, month) < (end_year, end_month):
        yield datetime(year, month, 1, tzinfo=timezone.utc)
        year, month = (year + 1, 1) if month == 12 else (year, month + 1)


def _reference(snapshot: dict, start: str, end: str) -> list[dict]:
    """Mỗi tháng: entry nào phủ **toàn bộ** tháng và state còn active."""
    rows = entries(snapshot)
    parsed = [
        {**r, "_start": _dt(r["start"]), "_end": _dt(r["end"])} for r in rows
    ]
    out = []
    for month_start in _months(start, end):
        nxt = month_start.replace(
            year=month_start.year + (month_start.month == 12),
            month=1 if month_start.month == 12 else month_start.month + 1,
        )
        active = [
            r for r in parsed
            if r["state"] in ACTIVE_STATES and r["_start"] <= month_start and r["_end"] >= nxt
        ]
        out.append(_month_record(month_start, active))
    return out


def _month_record(month_start, active):
    per_operator = Counter(r["operator"] for r in active)
    total = len(active) or 1
    return {
        "month": month_start.strftime("%Y-%m"),
        "entries": len(active),
        "operators": len(per_operator),
        "operator_names": sorted(per_operator),
        "min_mmd": min((r["mmd"] for r in active), default=None),
        "hhi_operators": round(
            sum((c / total) ** 2 for c in per_operator.values()) * 10000
        ),
    }


def _indexed(rows, start, end):
    """Một entry phủ tháng i nếu start <= m[i] và m[i+1] <= end."""
    edges = list(_months(start, end))
    if not edges:
        return []
    buckets = [[] for _ in edges]
    edges.append(datetime.strptime(end, "%Y-%m").replace(tzinfo=timezone.utc))
    for row in rows:
        if row["state"] not in ACTIVE_STATES:
            continue
        # Snapshot v3 đã xác minh dùng ISO 8601 UTC với giây toàn phần.
        lo = bisect_left(edges, datetime.fromisoformat(row["start"]))
        hi = bisect_right(edges, datetime.fromisoformat(row["end"])) - 1
        for i in range(lo, hi):
            buckets[i].append(row)
    return [_month_record(m, b) for m, b in zip(edges[:-1], buckets)]


def timeline(snapshot: dict, start: str, end: str, *, optimized: bool = True) -> list[dict]:
    if optimized:
        return _indexed(entries(snapshot), start, end)
    return _reference(snapshot, start, end)


def analyze(snapshot: dict, start: str, end: str, *, min_operators: int = 3, optimized: bool = True) -> dict:
    """Tổng hợp coverage + rủi ro phụ thuộc một operator."""
    rows = entries(snapshot)
    months = _indexed(rows, start, end) if optimized else _reference(snapshot, start, end)
    if not months:
        raise ValueError("cửa sổ rỗng: start phải trước end")

    ops_per_month = [m["operators"] for m in months]
    worst = min(months, key=lambda m: (m["operators"], m["entries"]))
    below = [m for m in months if m["operators"] < min_operators]
    single = [m for m in months if m["operators"] <= 1]

    longest_run, run = 0, 0
    for m in months:
        run = run + 1 if m["operators"] <= 1 else 0
        longest_run = max(longest_run, run)

    overlapping = [
        r for r in rows
        if r["state"] in ACTIVE_STATES
        and r["end"] > months[0]["month"] + "-01T00:00:00Z"
        and r["start"] < end + "-01T00:00:00Z"  # biên phải mở của cả cửa sổ
    ]
    # Slide 26: mỗi entry phải phủ ít nhất một tháng trọn vẹn.
    # Với mốc ISO UTC của snapshot, thứ tự từ điển cũng là thứ tự thời gian.
    edges = [m["month"] + "-01T00:00:00Z" for m in months] + [end + "-01T00:00:00Z"]
    active_in_window = []
    for r in overlapping:
        i = bisect_left(edges, r["start"])
        if i + 1 < len(edges) and r["end"] >= edges[i + 1]:
            active_in_window.append(r)
    slow = [r for r in active_in_window if r["mmd"] > MMD_RISK_THRESHOLD]
    partial_slow = sum(r["mmd"] > MMD_RISK_THRESHOLD for r in overlapping)
    retired_future = [
        r for r in rows
        if r["state"] == "retired" and r["end"] > months[0]["month"] + "-01T00:00:00Z"
    ]

    return {
        "window": {"start": start, "end": end, "months": len(months)},
        "entries_total": len(rows),
        "operators_total": len({r["operator"] for r in rows}),
        "states": dict(Counter(r["state"] for r in rows)),
        "coverage": {
            "min_operators_in_a_month": min(ops_per_month),
            "mean_operators_in_a_month": round(sum(ops_per_month) / len(months), 2),
            "months_below_threshold": len(below),
            "threshold": min_operators,
            "coverage_score": round(1 - len(below) / len(months), 4),
            "single_operator_months": [m["month"] for m in single],
            "longest_single_operator_run": longest_run,
            "worst_month": worst,
        },
        "mmd_risk": {
            "active_entries_in_window": len(active_in_window),
            "entries_above_threshold": len(slow),
            "share_slow_pct": round(len(slow) / len(active_in_window) * 100, 1)
            if active_in_window else 0.0,
            "threshold_seconds": MMD_RISK_THRESHOLD,
            "mmd_24h_entries": sum(1 for r in rows if r["mmd"] == MMD_24H),
        },
        "mmd_any_overlap": {
            "active_entries_in_window": len(overlapping),
            "entries_above_threshold": partial_slow,
            "threshold_seconds": MMD_RISK_THRESHOLD,
            "share_slow_pct": round(100 * partial_slow / len(overlapping), 1) if overlapping else 0.0,
        },
        "lifecycle": {
            "retired_with_future_end": [
                {"name": r["name"], "operator": r["operator"], "end": r["end"]}
                for r in retired_future
            ],
            "readonly_entries": sum(1 for r in rows if r["state"] == "readonly"),
        },
        "timeline": months,
        "disclaimer": (
            "Đơn vị đo là log entry/operator, không phải certificate share. "
            "Không dùng để thực thi CT enforcement ngoài Chrome."
        ),
    }


def risk_findings(result: dict, *, min_operators: int = 3) -> list[dict]:
    """Sinh finding có code + severity + evidence, cùng style verifier."""
    findings = []
    cov = result["coverage"]

    if cov["single_operator_months"]:
        findings.append({
            "code": "GOV-001",
            "severity": "critical",
            "message": "Có tháng chỉ một operator phủ toàn bộ cửa sổ",
            "evidence": f"months={cov['single_operator_months']} "
                        f"longest_run={cov['longest_single_operator_run']}",
            "remediation": "Duy trì thêm operator độc lập phủ cùng cửa sổ thời gian",
        })
    if cov["months_below_threshold"]:
        findings.append({
            "code": "GOV-002",
            "severity": "high",
            "message": f"Có tháng dưới ngưỡng {min_operators} operator",
            "evidence": f"{cov['months_below_threshold']}/{result['window']['months']} tháng, "
                        f"thấp nhất {cov['min_operators_in_a_month']} operator",
            "remediation": "Bổ sung log hoặc mở rộng temporal interval của operator hiện có",
        })
    mmd = result["mmd_risk"]
    if mmd["share_slow_pct"] >= 50:
        findings.append({
            "code": "GOV-003",
            "severity": "medium",
            "message": "Phần lớn entry active có MMD trên 1 giờ",
            "evidence": f"{mmd['entries_above_threshold']}/"
                        f"{mmd['active_entries_in_window']} entry "
                        f"({mmd['share_slow_pct']}%)",
            "remediation": "Đối chiếu SLO riêng; MMD không phải latency đo được",
        })
    for item in result["lifecycle"]["retired_with_future_end"]:
        findings.append({
            "code": "GOV-004",
            "severity": "low",
            "message": "Entry retired nhưng end_exclusive ở tương lai",
            "evidence": f"{item['operator']}/{item['name']} end={item['end']}",
            "remediation": "Lọc đồng thời state và temporal interval khi thống kê",
        })
    return findings
