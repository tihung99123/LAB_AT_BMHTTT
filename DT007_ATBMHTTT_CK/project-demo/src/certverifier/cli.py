"""CLI: inspect / evaluate / manifest / ct-summary. Offline-first."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .ct_metadata import load_snapshot, summarize
from .decision import evaluate
from .parse_x509 import ParseError, load_pem_certificates, parse_file
from .policy import load_policy
from .report import report_json, write_html, write_json


def _read(path: str) -> bytes:
    return Path(path).read_bytes()


def _certs(path: str):
    return load_pem_certificates(_read(path)) if path else []


def cmd_inspect(args) -> int:
    try:
        record = parse_file(args.cert)
    except (ParseError, OSError) as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=False, indent=2))
        return 1
    print(json.dumps(record.to_dict(), ensure_ascii=False, indent=2, sort_keys=True))
    return 0


def cmd_evaluate(args) -> int:
    policy, name, sha = ({}, "none", "")
    if args.policy:
        policy, name, sha = load_policy(args.policy)

    intermediates = _certs(args.chain) if args.chain else []
    anchors = _certs(args.trust) if args.trust else None

    report = evaluate(
        _read(args.cert),
        intermediates=intermediates,
        trust_anchors=anchors,
        hostname=args.hostname,
        policy=policy,
        policy_name=name,
        policy_sha256=sha,
    )

    if args.ct_manifest:
        snapshot, snapshot_sha = load_snapshot(args.ct_snapshot)
        report.provenance = {
            "ct_snapshot": str(args.ct_snapshot),
            "ct_snapshot_sha256": snapshot_sha,
            "ct_summary": summarize(snapshot),
        }

    if args.json:
        write_json(report, args.json)
    if args.html:
        write_html(report, args.html)
    print(report_json(report), end="")
    return 0 if report.verdict.value in ("PASS",) else 2


def cmd_manifest(args) -> int:
    snapshot, sha = load_snapshot(args.snapshot)
    manifest = {
        "source": str(args.snapshot),
        "sha256": sha,
        "summary": summarize(snapshot),
    }
    print(json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True))
    if args.out:
        Path(args.out).write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="certverifier", description="Offline X.509 verifier")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("inspect", help="parse và in metadata certificate")
    p.add_argument("--cert", required=True)
    p.set_defaults(func=cmd_inspect)

    p = sub.add_parser("evaluate", help="evaluate leaf với policy/chain/hostname")
    p.add_argument("--cert", required=True)
    p.add_argument("--chain", help="PEM chứa intermediates")
    p.add_argument("--trust", help="PEM chứa trust anchors")
    p.add_argument("--hostname")
    p.add_argument("--policy")
    p.add_argument("--json", help="ghi JSON report")
    p.add_argument("--html", help="ghi HTML report")
    p.add_argument("--ct-manifest", action="store_true", help="kèm provenance CT snapshot")
    p.add_argument("--ct-snapshot", default="../docs/assets/log_list_v3_snapshot_20261206.json")
    p.set_defaults(func=cmd_evaluate)

    p = sub.add_parser("manifest", help="thống kê CT log list snapshot")
    p.add_argument("--snapshot", required=True)
    p.add_argument("--out")
    p.set_defaults(func=cmd_manifest)
    return parser


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
