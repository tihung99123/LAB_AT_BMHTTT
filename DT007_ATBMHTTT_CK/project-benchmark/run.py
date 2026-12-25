"""Chạy từ thư mục bất kỳ bằng python project-benchmark/run.py [--open]."""
import argparse
import csv
import json
import os
import sys
import webbrowser
from datetime import datetime, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile

import bench
from evidence import DATA, HERE, ROOT, DEMO, digest, paper_evidence, require


def save_csv(path, header, rows):
    with path.open("w", encoding="utf-8-sig", newline="") as out:
        writer = csv.writer(out)
        writer.writerow(header)
        writer.writerows(rows)


def save_json(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def render(data, template):
    payload = json.dumps(data, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    payload = payload.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    require(template.count("%%DATA%%") == 1, "Mẫu giao diện phải có một vị trí dữ liệu.")
    return template.replace("%%DATA%%", payload)


def record_sources(lab):
    sources = [*DATA.glob("*.json"), *HERE.glob("*.py"), HERE / "dashboard.html", ROOT / "tyaf018.pdf",
               *bench.FIX.glob("*.pem"), bench.FIX / "labels.json", *bench.ASSETS.glob("*.json"),
               *bench.ASSETS.glob("*.sig"), *bench.ASSETS.glob("*.pem"), *DEMO.glob("configs/*.yaml"),
               *DEMO.glob("src/certverifier/*.py"), *DEMO.glob("artifacts/*.json"),
               *ROOT.glob("project-ctgov/ctgov/*.py"), *ROOT.glob("project-ctgov/artifacts/*.json")]
    return {**{p.relative_to(ROOT).as_posix(): digest(p) for p in sorted(sources)},
            "selected_lab_sha256": digest(lab)}


def execute(runs, seed, lab, destination=None):
    require(4 <= runs <= 100 and runs % 2 == 0, "Chọn số vòng chẵn từ 4 đến 100 để cân bằng thứ tự.")
    started = datetime.now(timezone.utc)
    stamp = started.strftime("%Y%m%d-%H%M%S-%fZ")
    folder = destination or HERE / "runs" / stamp
    if folder.exists():
        raise ValueError("Thư mục đầu ra đã có. Hãy chọn một đường dẫn mới.")
    print("1/4  Đối chiếu bài báo, SC22 và nhãn gốc…", flush=True)
    evidence = paper_evidence()
    require(all(evidence["result"][k] for k in ("sample_match","vote_match","table_match")), "Cần rà lại dữ liệu bài báo")
    policies = bench.profiles()
    original = bench.prepare(bench.original_cases())
    extended = bench.prepare(bench.lab_cases(lab))
    initial, _ = bench.quality(original, policies)
    previous = bench.historical_check(initial)
    quality, base = bench.quality(extended, policies)
    evidence["duration"] = bench.duration_experiment(extended, policies, evidence["paper"]["lifetime"]["days_2017"])
    oracle = bench.openssl_check(extended)
    print(f"2/4  X.509 · {runs} vòng × {len(extended)} ca × 5 phiên bản…", flush=True)
    raw = []
    x = bench.measure_x509(extended, policies, base, runs, seed, raw)
    print("3/4  Kiểm tra chữ ký, đối chiếu kết quả và đo CT…", flush=True)
    ct = bench.measure_ct(runs, seed, raw)
    print("4/4  Xuất báo cáo và dữ liệu gốc…", flush=True)
    env = bench.environment()
    sources = record_sources(lab)
    params = dict(runs=runs, seed=seed, id=stamp, started=started.isoformat(timespec="seconds"),
                  at=bench.AT.isoformat(), dataset_sha256=digest(lab),
                  policies={k: p[2] for k,p in policies.items()}, raw_n=len(raw),
                  strict_days=policies["V2"][0]["max_validity_days"])
    data = dict(schema="dt007/1.0", evidence=evidence, environment=env, config=params,
                original=initial, history=previous, extended=quality, oracle=oracle, x509=x, ct=ct)
    html = render(data, (HERE / "dashboard.html").read_text(encoding="utf-8"))
    folder.mkdir(exist_ok=False, parents=True)
    save_json(folder / "summary.json", data)
    save_json(folder / "sources.json", sources)
    save_csv(folder / "timings.csv", ["workload","round","position","variant","case_or_iter","elapsed_ns"],raw)
    save_csv(folder / "cases.csv", ["dataset","id","scenario","expect","rule","variant","verdict","rules","match"],
             ([part, row["id"], row["title"], row["expected"], row["rule"], k, r["verdict"],
               " ".join(r["rules"]), r["verdict"] == row["expected"]]
              for part in ("original", "extended") for row in data[part]["rows"] for k,r in row["results"].items()))
    save_csv(folder / "performance.csv", ["workload","variant","n","median_ms","p95_ms","cpu_ms_unit","per_second","cv_rounds"],
             ([part,k,r["count"],r["median_ms"],r["p95_ms"],r["cpu_ms_unit"],r["per_second"],r["cv_rounds"]]
              for part in ("x509","ct") for k,r in data[part]["stats"].items()))
    save_csv(folder / "ct_monthly.csv", ["month","operators","entries","min_mmd","hhi","names"],
             ([m["month"],m["operators"],m["entries"],m["min_mmd"],m["hhi_operators"],", ".join(m["operator_names"])]
              for m in ct["result"]["timeline"]))
    report = folder / "DT007_Benchmark.html"
    report.write_text(html, encoding="utf-8", newline="\n")
    save_json(folder / "checksums.json", {p.name:digest(p) for p in sorted(folder.iterdir()) if p.is_file()})
    if destination is None:
        target = ROOT / report.name
        with NamedTemporaryFile(dir=ROOT, delete=False) as f:
            tmp = Path(f.name)
            f.write(report.read_bytes())
        try:
            os.replace(tmp, target)
        finally:
            tmp.unlink(missing_ok=True)
    for label, part in [("X.509",x), ("CT",ct)]:
        pair = part["pair"]
        print(f"{label}: {pair['speedup']:.3f}x, bootstrap 95% [{pair['low']:.3f}, {pair['high']:.3f}]")
    print("OpenSSL:", oracle["status"], "· V2/V3 FN:", quality["metrics"]["V2"]["fn"],quality["metrics"]["V3"]["fn"])
    print("Báo cáo:", report)
    return report


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--runs", type=int, default=20)
    p.add_argument("--seed", type=int, default=20261206)
    p.add_argument("--lab", type=Path, default=DATA / "lab200.json")
    p.add_argument("--out", type=Path, help="Thư mục mới. Nếu truyền, không thay bản HTML ở gốc.")
    p.add_argument("--open", action="store_true", help="Mở báo cáo vừa đo trong trình duyệt")
    args = p.parse_args()
    report = execute(args.runs, args.seed, args.lab.resolve(), args.out.resolve() if args.out else None)
    if args.open:
        webbrowser.open(report.resolve().as_uri())


if __name__ == "__main__":
    main()
