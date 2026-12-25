"""Thử nghiệm ghép cặp trên cùng máy. Không giao tiếp mạng."""
from __future__ import annotations

import math
import os
import platform
import random
import shutil
import statistics as st
import subprocess
import sys
import tempfile
import time
from collections import Counter
from datetime import datetime, timezone
from importlib.metadata import version
from pathlib import Path

from evidence import ASSETS, DATA, DEMO, ROOT, digest, load, require, verified_snapshot

sys.path[:0] = [str(DEMO / "src"), str(ROOT / "project-ctgov")]
from certverifier.decision import evaluate
from certverifier.parse_x509 import ParseError, parse_certificate, load_pem_certificates
from certverifier.policy import load_policy
from ctgov import core
from cryptography.hazmat.backends.openssl.backend import backend

AT = datetime(2026, 12, 6, tzinfo=timezone.utc)
FIX = DEMO / "data" / "fixtures"
POLICIES = {"V1": "baseline", "V2": "strict-2026", "OPT": "strict-2026", "V3": "strict-intermediate"}
VARIANTS = ["B0", *POLICIES]
START, END = "2026-01", "2028-01"


def environment():
    cpu = platform.processor() or platform.machine()
    if Path("/proc/cpuinfo").exists():
        cpu = next((x.split(":", 1)[-1].strip() for x in Path("/proc/cpuinfo").read_text().splitlines()
                    if x.startswith("model name")), cpu)
    return dict(python=platform.python_version(), platform=platform.system() + " " + platform.release(),
                logical_cpus=os.cpu_count(), cpu=cpu, openssl=backend.openssl_version_text(),
                versions={n: version(n) for n in ("cryptography", "PyYAML", "jsonschema")})


def original_cases():
    cases = []
    for name, row in sorted(load(FIX / "labels.json").items()):
        cases.append(dict(id=name, kind=name.removesuffix(".pem"), title=name, expected=row["verdict"],
                          rule=next(iter(row["faults"]), "").removesuffix("-strict-only") or None,
                          hostname=row["hostname"], leaf=(FIX / name).read_bytes(),
                          inter=(FIX / row.get("chain", "chain_valid.pem")).read_bytes(),
                          root=(FIX / row.get("trust", "trust_root.pem")).read_bytes()))
    return cases


def lab_cases(path):
    data = load(path)
    require(datetime.fromisoformat(data["at"]) == AT, "Sai mốc thời gian của lab")
    cases = []
    for raw in data["cases"]:
        case = {**raw, "leaf": raw["leaf"].encode("ascii")}
        for field in ("inter", "root"):
            case[field] = data["public"][raw[field]].encode("ascii") if raw[field] else None
        cases.append(case)
    counts = Counter(c["kind"] for c in cases)
    require(len(counts) == 20 and set(counts.values()) == {10} and
            len({c["id"] for c in cases}) == len({c["leaf"] for c in cases}) == 200,
            "Lab phải có 20 nhóm × 10 đầu vào khác nhau")
    return cases


def prepare(cases):
    for c in cases:
        c["intermediates"] = load_pem_certificates(c["inter"]) if c["inter"] else []
        c["anchors"] = load_pem_certificates(c["root"]) if c["root"] else None
    return cases


def profiles():
    result = {k: load_policy(DEMO / "configs" / f"{v}.yaml") for k, v in POLICIES.items()}
    strict, revised = (result[k][0] for k in ("V2", "V3"))
    require(revised == {**strict, "name":"strict-intermediate", "check_intermediate_validity": True},
            "V3 phải giữ nguyên các điều kiện của V2 ngoài kiểm tra thời gian CA trung gian")
    return result


def run_case(c, key, policies):
    if key == "B0":
        try:
            parse_certificate(c["leaf"])
        except ParseError:
            return {"verdict": "ERROR", "rules": ["INPUT-001"]}
        return {"verdict": "PASS", "rules": []}
    policy, name, sha = policies[key]
    return evaluate(c["leaf"], intermediates=c["intermediates"], trust_anchors=c["anchors"],
                    hostname=c["hostname"], policy=policy, policy_name=name, policy_sha256=sha,
                    now=AT, optimized=key in ("OPT", "V3"))


def normalize(report):
    if isinstance(report, dict):
        return report
    r = report.to_dict()
    for field in ("runtime_ms", "evaluated_at"):
        del r[field]
    return r


def minimal(r):
    if "rules" in r:
        return r
    return dict(verdict=r["verdict"], rules=[f["rule_id"] for f in r["findings"]])


def calc_metrics(items, key):
    counts = Counter()
    for c in items:
        got = c["results"][key]
        v = got["verdict"]
        require(v in ("PASS", "FAIL", "ERROR"), f"Không thể nhị phân hóa {v}")
        hit = v != "PASS"
        counts[("t" if hit == (c["expected"] != "PASS") else "f") + ("p" if hit else "n")] += 1
        counts["matches"] += c["expected"] == v
        counts["warnings"] += bool(got["rules"]) and v == "PASS"
        if c["rule"]:
            counts["rule_cases"] += 1
            counts["rule_hits"] += c["rule"] in got["rules"]
    tp, fp, tn, fn = [counts[k] for k in ("tp", "fp", "tn", "fn")]
    def ratio(n, d):
        return n / d if d else None
    return dict(n=len(items), tp=tp, tn=tn, fp=fp, fn=fn, matches=counts["matches"],
                recall=ratio(tp, tp+fn), precision=ratio(tp, tp+fp), fpr=ratio(fp, fp+tn),
                warnings=counts["warnings"], rule_cases=counts["rule_cases"], rule_hits=counts["rule_hits"])


def quality(cases, policies):
    rows, comparable = [], {}
    for c in cases:
        row = {k: c[k] for k in ("id", "kind", "title", "expected", "rule", "hostname")}
        full = {k: normalize(run_case(c, k, policies)) for k in VARIANTS}
        require(full["V2"] == full["OPT"], "Khác kết quả tối ưu ở " + c["id"])
        comparable[c["id"]] = full["V2"]
        row["results"] = {k: minimal(v) for k, v in full.items()}
        cert = full["V2"]["certificate"]
        row["days"] = cert["validity_days"] if cert else None
        rows.append(row)
    return dict(rows=rows, metrics={k: calc_metrics(rows, k) for k in VARIANTS}), comparable


def historical_check(result):
    ref = load(DEMO / "artifacts" / "summary.json")
    raw = load(DEMO / "artifacts" / "raw_results.json")
    lookup = {c["id"]: c["results"] for c in result["rows"]}
    mismatches = [r["fixture"] for r in raw if
                  lookup[r["fixture"]][r["variant"]]["verdict"] != r["verdict"]
                  or sorted(lookup[r["fixture"]][r["variant"]]["rules"]) != sorted(r["rules"])]
    return dict(date=ref["generated_at"], count=len(raw), mismatches=mismatches,
                labels_identical=digest(FIX / "labels.json") == ref["labels_sha256"],
                env=ref["environment"], median={k: ref["metrics"][k]["median_runtime_ms"]
                                                for k in ("B0", "V1", "V2")})


def summarize(t, cpu, rounds):
    total = sum(t)
    return dict(median_ms=st.median(t) / 1e6, p95_ms=sorted(t)[math.ceil(.95*len(t))-1] / 1e6,
                per_second=len(t)*1e9/total, cpu_ms_unit=sum(cpu)/len(t)/1e6,
                mean_ms=st.mean(t)/1e6, count=len(t),
                round_mean_ms=rounds, cv_rounds=st.stdev(rounds) / st.mean(rounds))


def paired(left, right, seed):
    """Trung vị các tỷ số ghép cặp, bootstrap theo vòng đo hoàn chỉnh."""
    values = [x/y for x, y in zip(left, right, strict=True)]
    rng = random.Random(seed)
    boots = sorted(st.median(rng.choices(values, k=len(values))) for _ in range(5000))
    speed = st.median(values)
    return dict(speedup=speed, reduction_pct=100*(1-1/speed), low=boots[124], high=boots[4874],
                pairs=values, wins=sum(v > 1 for v in values))


def measure_x509(cases, policies, base, runs, seed, raw):
    rng = random.Random(seed)
    times = {k: [] for k in VARIANTS}
    cpu = {k: [] for k in VARIANTS}
    rounds = {k: [] for k in VARIANTS}
    checks = {k: {} for k in VARIANTS}
    # Warm-up covers every type of input. Neither execution times nor quality counts include it.
    for key in VARIANTS:
        for c in cases:
            checks[key][c["id"]] = minimal(normalize(run_case(c, key, policies)))
    draws = list(cases)
    for n in range(runs):
        rng.shuffle(draws)
        order = VARIANTS.copy()
        rng.shuffle(order)
        # Đảo thứ tự V2 và OPT giữa các vòng liên tiếp.
        i, j = sorted([order.index("V2"), order.index("OPT")])
        order[i], order[j] = ("OPT", "V2") if n % 2 else ("V2", "OPT")
        for position, k in enumerate(order):
            ns, results = [], []
            start_cpu = time.process_time_ns()
            for c in draws:
                tick = time.perf_counter_ns()
                obj = run_case(c, k, policies)
                dt = time.perf_counter_ns() - tick
                ns.append(dt)
                results.append(obj)
            cpu[k].append(time.process_time_ns()-start_cpu)
            times[k].extend(ns)
            rounds[k].append(st.mean(ns)/1e6)
            for c, dt, report in zip(draws, ns, results, strict=True):
                if k in ("V2", "OPT"):
                    require(normalize(report) == base[c["id"]], "Kết quả không ổn định ở " + c["id"])
                else:
                    observed = minimal(normalize(report))
                    require(observed == checks[k][c["id"]], "Khác kết quả giữa các vòng: " + c["id"])
                raw.append(["X509", n+1, position+1, k, c["id"], dt])
            del results
    stats = {k: summarize(times[k], cpu[k], rounds[k]) for k in VARIANTS}
    return dict(stats=stats, pair=paired(rounds["V2"], rounds["OPT"], seed), cpu_ns=cpu)


def measure_ct(runs, seed, raw, repeats=16):
    snap, manifest = verified_snapshot()
    methods = {"REF": False, "OPT": True}
    def work(k):
        obj = core.analyze(snap, START, END, optimized=methods[k])
        obj["findings"] = core.risk_findings(obj)
        return obj
    ref = work("REF")
    require(ref == work("OPT"), "Kết quả hai thuật toán CT khác nhau")
    old = load(DATA / "ct-original.json")
    changed = [k for k in ref if ref[k] != old.get(k)]
    times, cpu, rounds = ({k: [] for k in methods} for _ in range(3))
    for n in range(runs):
        for pos, k in enumerate(("OPT", "REF") if n%2 else ("REF", "OPT")):
            ns = []
            used = 0
            for i in range(repeats):
                cpu0 = time.process_time_ns()
                tick = time.perf_counter_ns()
                obj = work(k)
                dt = time.perf_counter_ns() - tick
                used += time.process_time_ns()-cpu0
                require(obj == ref, "Sai khác trong vòng đo CT")
                ns.append(dt)
                raw.append(["CT", n+1, pos+1, k, i+1, dt])
            cpu[k].append(used)
            times[k].extend(ns)
            rounds[k].append(st.mean(ns)/1e6)
    stats = {k: summarize(times[k], cpu[k], rounds[k]) for k in methods}
    # Chỉ dùng các trường phục vụ tính toán, không nhúng URL dịch vụ log.
    fields = ("operator", "kind", "state", "start", "end", "mmd")
    rows = [{field: row[field] for field in fields} for row in core.entries(snap)]
    return dict(stats=stats, pair=paired(rounds["REF"], rounds["OPT"], seed), cpu_ns=cpu,
                entries=rows, result=ref, changed=changed, old_mmd=old["mmd_risk"], repeats=repeats,
                sha256=manifest["sha256"], version=snap["version"], date=manifest["retrieved_at_utc"],
                source=manifest["source_url"])


def openssl_check(cases):
    """Cross-check only the three simple profiles for which the comparison is meaningful."""
    binary = shutil.which("openssl")
    if not binary:
        return {"status": "SKIP", "why": "Không tìm thấy openssl trong PATH", "rows": []}
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        try:
            ver = subprocess.check_output([binary, "version"], text=True, timeout=5).strip()
            rows = []
            for c in cases:
                if c["kind"] not in {"rsa", "expiredca", "futureca"}:
                    continue
                for key in ("leaf", "inter", "root"):
                    (d / (key + ".pem")).write_bytes(c[key])
                proc = subprocess.run([binary, "verify", "-attime", str(int(AT.timestamp())),
                                       "-CAfile", "root.pem", "-untrusted", "inter.pem",
                                       "-verify_hostname", c["hostname"], "leaf.pem"],
                                      cwd=d, capture_output=True, text=True, errors="replace", timeout=5)
                evidence = (proc.stdout + proc.stderr).strip()
                marker = {"expiredca": "error 10 at 1 depth", "futureca": "error 9 at 1 depth"}
                match = ((proc.returncode == 0) if c["kind"] == "rsa" else
                         (proc.returncode != 0 and marker[c["kind"]] in evidence))
                rows.append(dict(id=c["id"], expected=c["expected"], code=proc.returncode,
                                 matches=match, output=evidence[:400]))
            return dict(status="PASS" if len(rows) == 30 and all(r["matches"] for r in rows) else "CHECK", version=ver, rows=rows)
        except (OSError, subprocess.SubprocessError) as exc:
            return {"status":"SKIP", "why":str(exc), "rows":[]}


def duration_experiment(cases, policies, historic_days):
    """Giữ nguyên các điều kiện khác, thay đúng ngưỡng ngày rồi chạy lại verifier."""
    import hashlib
    import json

    base = policies["V2"][0]
    outputs = {}
    for days in (historic_days, base["max_validity_days"]):
        policy = {**base, "max_validity_days": days, "name": f"lab-{days}"}
        encoded = json.dumps(policy, sort_keys=True).encode("utf-8")
        params = {"OPT": (policy, policy["name"], hashlib.sha256(encoded).hexdigest())}
        samples = [run_case(c, "OPT", params) for c in cases]
        count = sum(any(f.rule_id == "PROF-001" for f in r.findings) for r in samples)
        readable = [r.certificate for r in samples if r.certificate is not None]
        require(count == sum(rec.validity_days > days for rec in readable),
                "Mô phỏng ngày và mã PROF-001 khác nhau")
        outputs[str(days)] = dict(warnings=count, parsed=len(readable), policy_sha256=params["OPT"][2])
    return outputs
