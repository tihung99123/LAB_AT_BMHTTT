"""Chạy toàn bộ fixture qua CLI và so verdict với nhãn trong labels.json."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    labels = json.loads((ROOT / "data/fixtures/labels.json").read_text(encoding="utf-8"))
    bad = 0
    print(f"{'fixture':28}{'verdict':10}{'nhãn':10}{'khớp'}")
    for name, meta in labels.items():
        cmd = [sys.executable, "-m", "certverifier.cli", "evaluate",
               "--cert", f"data/fixtures/{name}", "--policy", "configs/strict-2026.yaml",
               "--chain", f"data/fixtures/{meta.get('chain', 'chain_valid.pem')}",
               "--trust", f"data/fixtures/{meta.get('trust', 'trust_root.pem')}"]
        if meta.get("hostname"):
            cmd += ["--hostname", meta["hostname"]]
        proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True,
                              encoding="utf-8", errors="replace")
        try:
            verdict = json.loads(proc.stdout)["verdict"]
        except Exception:
            verdict = "PARSE-ERR"
        ok = verdict == meta["verdict"]
        bad += not ok
        print(f"{name:28}{verdict:10}{meta['verdict']:10}{'OK' if ok else 'DIFF'}")
    print(f"\n{len(labels) - bad}/{len(labels)} fixture khớp nhãn")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
