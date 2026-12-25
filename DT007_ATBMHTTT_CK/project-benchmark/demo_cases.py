"""Xuất 3 ca so sánh tại mốc cố định của bài thuyết trình. Không dùng mạng."""
import argparse
from pathlib import Path
import bench
from evidence import DATA
from certverifier.report import write_json, write_html

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out", type=Path, default=Path("demo-moi"))
    dst = p.parse_args().out
    dst.mkdir(parents=True, exist_ok=False)
    profiles = bench.profiles()
    for c in bench.prepare(bench.lab_cases(DATA / "lab200.json")):
        if c["id"] not in ("expiredca-01","futureca-01","rsa-01"):
            continue
        folder = dst / c["id"]
        folder.mkdir()
        for f in ("leaf","root","inter"):
            (folder / (f+".pem")).write_bytes(c[f])
        (folder / "hostname.txt").write_text(c["hostname"]+"\n",encoding="utf-8")
        for k in ("V2","V3"):
            r = bench.run_case(c,k,profiles)
            write_json(r, folder/(k+".json"))
            write_html(r, folder/(k+".html"))
            print(c["id"], bench.AT.isoformat(), k, r.verdict.value, [f.rule_id for f in r.findings])

if __name__=="__main__":
    main()
