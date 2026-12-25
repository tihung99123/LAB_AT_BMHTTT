"""Đọc CT log-list snapshot cho mục đích provenance/metadata.

KHÔNG dùng module này để thực thi CT enforcement (vi phạm Acceptable Use Policy
của Chrome CT log list). Chỉ thống kê metadata offline.
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path

STATES = ("usable", "qualified", "readonly", "retired")


def load_snapshot(path: str | Path) -> tuple[dict, str]:
    raw = Path(path).read_bytes()
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


def iter_logs(snapshot: dict):
    """Yield dict cho từng log entry, gồm cả regular và tiled."""
    for operator in snapshot.get("operators", []):
        for kind in ("logs", "tiled_logs"):
            for log in operator.get(kind, []):
                state = next(iter(log["state"]))
                yield {
                    "operator": operator["name"],
                    "kind": kind,
                    "name": log["name"],
                    "log_id": log["log_id"],
                    "state": state,
                    "state_timestamp": log["state"][state]["timestamp"],
                    "mmd": log["mmd"],
                    "start_inclusive": log["temporal_interval"]["start_inclusive"],
                    "end_exclusive": log["temporal_interval"]["end_exclusive"],
                }


def summarize(snapshot: dict) -> dict:
    """Thống kê metadata. Không suy ra CA share hay certificate count."""
    logs = list(iter_logs(snapshot))
    total = len(logs) or 1
    operator_counts = Counter(log["operator"] for log in logs)
    hhi = sum((c / total) ** 2 for c in operator_counts.values()) * 10000
    ranked = operator_counts.most_common()
    return {
        "payload_version": snapshot.get("version"),
        "log_list_timestamp": snapshot.get("log_list_timestamp"),
        "operators": len(snapshot.get("operators", [])),
        "entries": len(logs),
        "unique_log_ids": len({log["log_id"] for log in logs}),
        "states": dict(Counter(log["state"] for log in logs)),
        "mmd": {str(k): v for k, v in sorted(Counter(log["mmd"] for log in logs).items())},
        "operator_entries": dict(ranked),
        "hhi_over_entries": round(hhi),
        "top1_share_pct": round(ranked[0][1] / total * 100, 1) if ranked else 0.0,
        "top3_share_pct": round(sum(c for _, c in ranked[:3]) / total * 100, 1) if ranked else 0.0,
        "disclaimer": (
            "Log-entry share only. Not CA market share, not certificate share, "
            "not SCT contribution."
        ),
    }


def active_at(snapshot: dict, instant: str) -> list[dict]:
    """Entry có temporal_interval phủ instant và state không retired."""
    return [
        log
        for log in iter_logs(snapshot)
        if log["start_inclusive"] <= instant < log["end_exclusive"]
        and log["state"] != "retired"
    ]
