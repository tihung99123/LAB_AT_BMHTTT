"""CLI cho ctgov: analyze / timeline / risk, xuất JSON + Markdown."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .core import analyze, load_snapshot, risk_findings

DEFAULT_SNAPSHOT = Path(__file__).resolve().parents[2] / "docs" / "assets" / \
    "log_list_v3_snapshot_20261206.json"


def _dump(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def _markdown(result: dict, findings: list[dict]) -> str:
    cov = result["coverage"]
    mmd = result["mmd_risk"]
    lines = [
        "# CT log governance coverage",
        "",
        f"Cửa sổ: {result['window']['start']} → {result['window']['end']} "
        f"({result['window']['months']} tháng)",
        "",
        "## Coverage",
        "",
        "| Chỉ số | Giá trị |",
        "|---|---:|",
        f"| Operator tối thiểu trong 1 tháng | {cov['min_operators_in_a_month']} |",
        f"| Operator trung bình / tháng | {cov['mean_operators_in_a_month']} |",
        f"| Tháng dưới ngưỡng {cov['threshold']} | {cov['months_below_threshold']} |",
        f"| Coverage score | {cov['coverage_score']} |",
        f"| Tháng chỉ 1 operator | {len(cov['single_operator_months'])} |",
        f"| Chuỗi tháng liên tiếp tệ nhất | {cov['longest_single_operator_run']} |",
        "",
        "## MMD",
        "",
        "| Chỉ số | Giá trị |",
        "|---|---:|",
        f"| Entry phủ trọn ít nhất một tháng | {mmd['active_entries_in_window']} |",
        f"| Entry MMD > {mmd['threshold_seconds']}s | {mmd['entries_above_threshold']} |",
        f"| Tỷ lệ chậm | {mmd['share_slow_pct']}% |",
        f"| Entry MMD 24h | {mmd['mmd_24h_entries']} |",
        "",
        "### Mẫu phụ tính cả entry chỉ giao một phần cửa sổ",
        "",
        f"{result['mmd_any_overlap']['entries_above_threshold']} / "
        f"{result['mmd_any_overlap']['active_entries_in_window']} mục có MMD trên 1 giờ "
        f"({result['mmd_any_overlap']['share_slow_pct']}%).",
        "",
        "## Risk findings",
        "",
        "| Code | Severity | Message | Evidence |",
        "|---|---|---|---|",
    ]
    lines += [
        f"| {f['code']} | {f['severity']} | {f['message']} | {f['evidence']} |"
        for f in findings
    ]
    lines += ["", "## Timeline theo tháng", "",
              "| Tháng | Entries | Operators | HHI |", "|---|---:|---:|---:|"]
    lines += [
        f"| {m['month']} | {m['entries']} | {m['operators']} | {m['hhi_operators']} |"
        for m in result["timeline"]
    ]
    lines += ["", f"> {result['disclaimer']}", ""]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ctgov")
    parser.add_argument("command", choices=("analyze", "timeline", "risk"))
    parser.add_argument("--snapshot", default=str(DEFAULT_SNAPSHOT))
    parser.add_argument("--start", default="2026-01")
    parser.add_argument("--end", default="2028-01")
    parser.add_argument("--min-operators", type=int, default=3)
    parser.add_argument("--json")
    parser.add_argument("--markdown")
    args = parser.parse_args(argv)

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    try:
        snapshot, sha = load_snapshot(args.snapshot)
        result = analyze(snapshot, args.start, args.end, min_operators=args.min_operators)
    except (OSError, ValueError, KeyError) as exc:
        print(f"lỗi: {exc}", file=sys.stderr)
        return 1
    findings = risk_findings(result, min_operators=args.min_operators)

    payload = (
        result["timeline"] if args.command == "timeline"
        else findings if args.command == "risk"
        else {"snapshot_sha256": sha, **result, "findings": findings}
    )
    print(_dump(payload), end="")

    if args.json:
        Path(args.json).write_text(_dump(payload), encoding="utf-8")
    if args.markdown:
        Path(args.markdown).write_text(_markdown(result, findings), encoding="utf-8")
        print(f"markdown -> {args.markdown}", file=sys.stderr)

    critical = any(f["severity"] == "critical" for f in findings)
    return 2 if critical else 0


if __name__ == "__main__":
    sys.exit(main())
