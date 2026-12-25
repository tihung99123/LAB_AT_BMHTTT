"""Chạy ma trận thực nghiệm trên fixtures có nhãn, xuất artifact + metric.

Variant: B0 (parse-only), V1 (baseline policy), V2 (strict policy).
Chạy:  python scripts/run_experiments.py --seed 20261206
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import platform
import statistics as st
import sys
import time
from datetime import datetime, timezone

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from certverifier.decision import evaluate  # noqa: E402
from certverifier.parse_x509 import load_pem_certificates  # noqa: E402
from certverifier.policy import load_policy  # noqa: E402

FIX = ROOT / "data" / "fixtures"
CFG = ROOT / "configs"
ART = ROOT / "artifacts"
NOW = datetime(2026, 12, 6, tzinfo=timezone.utc)


def load_labels() -> dict:
    return json.loads((FIX / "labels.json").read_text(encoding="utf-8"))


def run_variant(variant: str, labels: dict, policy: dict, name: str, sha: str) -> list[dict]:
    rows = []
    for filename in sorted(labels):
        label = labels[filename]
        leaf = (FIX / filename).read_bytes()
        started = time.perf_counter()

        if variant == "B0":
            from certverifier.parse_x509 import ParseError, parse_certificate

            try:
                rec = parse_certificate(leaf)
                verdict = "PASS"  # parse-only không kết luận trust
                rules = []
            except ParseError:
                verdict, rules = "ERROR", ["INPUT-001"]
            elapsed = (time.perf_counter() - started) * 1000
            rows.append({
                "fixture": filename, "variant": variant, "verdict": verdict,
                "rules": rules, "findings_count": len(rules),
                "runtime_ms": round(elapsed, 3),
                "expected": label["verdict"],
            })
            continue

        intermediates = load_pem_certificates(
            (FIX / label.get("chain", "chain_valid.pem")).read_bytes()
        )
        anchors = load_pem_certificates(
            (FIX / label.get("trust", "trust_root.pem")).read_bytes()
        )
        report = evaluate(
            leaf, intermediates=intermediates, trust_anchors=anchors,
            hostname=label.get("hostname"), policy=policy,
            policy_name=name, policy_sha256=sha, now=NOW,
        )
        elapsed = (time.perf_counter() - started) * 1000
        rows.append({
            "fixture": filename, "variant": variant, "verdict": report.verdict.value,
            "rules": [f.rule_id for f in report.findings],
            "findings_count": len(report.findings),
            "runtime_ms": round(elapsed, 3),
            "expected": label["verdict"],
        })
    return rows


RULE_CLASS = {
    "ALG-001": "signature_algorithm", "ALG-002": "key_size", "ALG-003": "key_size",
    "CHAIN-000": "chain", "CHAIN-001": "chain", "CHAIN-002": "chain",
    "CHAIN-003": "chain", "CHAIN-004": "chain", "CHAIN-005": "chain",
    "HOST-001": "hostname", "INPUT-001": "malformed",
    "PROF-001": "validity_profile", "PROF-002": "hostname",
    "PROF-003": "eku", "PROF-004": "basic_constraints",
    "TIME-001": "validity", "TIME-002": "validity", "TIME-003": "validity",
}


def fault_class(fault: str) -> str:
    key = fault.removesuffix("-strict-only")
    return RULE_CLASS.get(key, key.split("-")[0].lower())


def rule_class(rule: str) -> str:
    return RULE_CLASS.get(rule, rule.split("-")[0].lower())


def _gold_classes(faults: list[str], variant: str) -> set[str]:
    if variant == "V1":
        faults = [f for f in faults if not f.endswith("-strict-only")]
    return {fault_class(f) for f in faults}


def per_class(rows: list[dict], labels: dict, variant: str) -> dict:
    """Coverage/FP theo lớp lỗi; multi-label, không ép về một class."""
    gold = {r["fixture"]: _gold_classes(labels[r["fixture"]]["faults"], variant) for r in rows}
    got = {r["fixture"]: {rule_class(x) for x in r["rules"]} for r in rows}
    classes = sorted(set().union(*gold.values(), *got.values()))
    out = {}
    for cls in classes:
        expected = [r["fixture"] for r in rows if cls in gold[r["fixture"]]]
        hit = [f for f in expected if cls in got[f]]
        fp = [r["fixture"] for r in rows if cls in got[r["fixture"]] and cls not in gold[r["fixture"]]]
        out[cls] = {
            "n": len(expected), "tp": len(hit), "fn": len(expected) - len(hit),
            "fp": len(fp), "coverage": round(len(hit) / len(expected), 4) if expected else None,
        }
    return out


def runtime_stats(rows: list[dict]) -> dict:
    t = sorted(r["runtime_ms"] for r in rows)
    mean = st.mean(t)
    sd = st.stdev(t) if len(t) > 1 else 0.0
    return {
        "min_runtime_ms": round(t[0], 3),
        "max_runtime_ms": round(t[-1], 3),
        "mean_runtime_ms": round(mean, 3),
        "sd_runtime_ms": round(sd, 3),
        "cv_runtime": round(sd / mean, 4) if mean else 0.0,
        "p95_runtime_ms": round(t[max(0, int(0.95 * (len(t) - 1)))], 3),
        "median_runtime_ms": round(st.median(t), 3),
    }


def error_analysis(rows: list[dict], labels: dict) -> list[dict]:
    """Mọi sai khác giữa verdict/rule class và nhãn, kèm nguyên nhân đã biết."""
    out = []
    for r in rows:
        expected = _gold_classes(labels[r["fixture"]]["faults"], r["variant"])
        got = {rule_class(x) for x in r["rules"]}
        verdict_mismatch = (r["verdict"] != "PASS") != (r["expected"] != "PASS")
        warning_only = r["verdict"] == "PASS" and bool(r["rules"])
        if not verdict_mismatch and not warning_only and expected == got:
            continue
        if r["variant"] == "B0":
            cause = "parse-only: không có rule policy/chain/hostname"
        elif r["fixture"] == "long_validity.pem":
            cause = "PROF-001 là MEDIUM warning, cố tình không lật verdict"
        elif r["fixture"] == "leaf_is_ca.pem":
            cause = "leaf self-signed CA sinh thêm CHAIN-001 ngoài PROF-004"
        else:
            cause = "khác biệt giữa rule class và fault class đã gán nhãn"
        out.append({
            "fixture": r["fixture"], "variant": r["variant"],
            "expected_verdict": r["expected"], "got_verdict": r["verdict"],
            "expected_faults": labels[r["fixture"]]["faults"], "got_rules": r["rules"],
            "missing_classes": sorted(expected - got), "extra_classes": sorted(got - expected),
            "root_cause": cause,
        })
    return out


def metrics(rows: list[dict]) -> dict:
    """Nhị phân hoá: FAIL/ERROR = 'phát hiện lỗi', PASS = 'không phát hiện'."""
    tp = fp = tn = fn = 0
    for r in rows:
        truth_bad = r["expected"] != "PASS"
        pred_bad = r["verdict"] != "PASS"
        if truth_bad and pred_bad:
            tp += 1
        elif truth_bad and not pred_bad:
            fn += 1
        elif not truth_bad and pred_bad:
            fp += 1
        else:
            tn += 1
    total = tp + fp + tn + fn
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    fnr = fn / (fn + tp) if fn + tp else 0.0
    return {
        "n": total, "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": round(precision, 4), "recall": round(recall, 4),
        "fpr": round(fpr, 4), "fnr": round(fnr, 4),
        "balanced_accuracy": round((recall + (1 - fpr)) / 2, 4),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seed", default="20261206")
    parser.add_argument("--runs", type=int, default=3)
    args = parser.parse_args()

    ART.mkdir(parents=True, exist_ok=True)
    labels = load_labels()
    baseline, b_name, b_sha = load_policy(CFG / "baseline.yaml")
    strict, s_name, s_sha = load_policy(CFG / "strict-2026.yaml")

    all_rows: list[dict] = []
    for run_index in range(1, args.runs + 1):
        all_rows += run_variant("B0", labels, {}, "none", "")
        all_rows += run_variant("V1", labels, baseline, b_name, b_sha)
        all_rows += run_variant("V2", labels, strict, s_name, s_sha)
        print(f"run {run_index}/{args.runs} done")

    (ART / "raw_results.json").write_text(
        json.dumps(all_rows, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    summary = {}
    for variant in ("B0", "V1", "V2"):
        rows = [r for r in all_rows if r["variant"] == variant]
        # chỉ lấy run đầu để metric không bị nhân bản
        first = rows[: len(labels)]
        summary[variant] = metrics(first)
        summary[variant]["total_findings"] = sum(r["findings_count"] for r in first)
        summary[variant]["per_class"] = per_class(first, labels, variant)
        summary[variant].update(runtime_stats(rows))

    first_run = all_rows[: len(labels) * 3]
    error_cases = [
        r for r in all_rows
        if r["variant"] == "V2" and (r["verdict"] != "PASS") != (r["expected"] != "PASS")
    ]

    (ART / "summary.json").write_text(
        json.dumps(
            {
                "seed": args.seed,
                "runs": args.runs,
                "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "verification_time": NOW.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "fixture_count": len(labels),
                "labels_sha256": hashlib.sha256(
                    (FIX / "labels.json").read_bytes()
                ).hexdigest(),
                "environment": {
                    "python": platform.python_version(),
                    "platform": platform.platform(),
                },
                "policy_sha256": {"baseline": b_sha, "strict": s_sha},
                "metrics": summary,
                "error_cases": [
                    {"fixture": r["fixture"], "expected": r["expected"], "got": r["verdict"]}
                    for r in error_cases
                ],
                "error_analysis": error_analysis(first_run, labels),
            },
            ensure_ascii=False, indent=2, sort_keys=True,
        ) + "\n",
        encoding="utf-8",
    )

    print("\nVariant  precision  recall     fpr      fnr    bal_acc  median_ms  cv      findings")
    for variant in ("B0", "V1", "V2"):
        m = summary[variant]
        print(f"{variant:8} {m['precision']:<10} {m['recall']:<10} {m['fpr']:<8} "
              f"{m['fnr']:<6} {m['balanced_accuracy']:<8} {m['median_runtime_ms']:<10} "
              f"{m['cv_runtime']:<7} {m['total_findings']}")
    print(f"\nverdict mismatches (V2): {len(error_cases)} · "
          f"error-analysis rows: {len(error_analysis(first_run, labels))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
