# DT007 project-demo

Offline-first X.509 verifier: cryptographic chain checks are authoritative; policy findings are explicit and explainable. CT log list is metadata/provenance only and is **not** used for CT enforcement.

## Setup

From `project-demo/`:

```powershell
python -m pip install -e .
python scripts/prepare_fixtures.py
```

## Commands

```powershell
python -m certverifier.cli inspect --cert data/fixtures/valid.pem
python -m certverifier.cli evaluate --cert data/fixtures/valid.pem --chain data/fixtures/chain_valid.pem --trust data/fixtures/trust_root.pem --hostname valid.test --policy configs/strict-2026.yaml --json artifacts/valid.json --html artifacts/valid.html
python -m certverifier.cli manifest --snapshot ..\docs\assets\log_list_v3_snapshot_20261206.json
python scripts/check_all_fixtures.py   # 12/12 fixtures match labels.json, exit 0
python -m pytest -q
```

Exit code `0` is PASS; `2` means a deterministic FAIL/INDETERMINATE verdict; `1` means input/runtime error.

## Measured results (seed 20261206, 3 runs, 12 labelled fixtures)

| Variant | Precision | Recall | FPR | FNR | Balanced acc. | Median runtime | CV runtime | Findings |
|---|---|---|---|---|---|---|---|---|
| B0 parse-only | 1.00 | 0.10 | 0.00 | 0.90 | 0.55 | 0.103 ms | 0.9209 | 1 |
| V1 baseline policy | 1.00 | 1.00 | 0.00 | 0.00 | 1.00 | 0.627 ms | 0.6841 | 11 |
| V2 strict-2026 | 1.00 | 1.00 | 0.00 | 0.00 | 1.00 | 0.601 ms | 0.2364 | 12 |

`artifacts/summary.json` also contains `per_class` (coverage/TP/FN/FP by `chain`, `validity`, `hostname`, `key_size`, `basic_constraints`, `malformed`, `validity_profile`), runtime min/max/mean/SD/p95/CV, `verification_time`, `labels_sha256`, and a 13-row `error_analysis` table with root causes. Regenerate with:

```powershell
python scripts/run_experiments.py --seed 20261206 --runs 3
```

Interpretation limits: 12 fixtures is a smoke-test set, not a benchmark. Perfect precision/recall here means **the rules match the labels I injected**, not that the verifier generalizes to real WebPKI traffic. V1 and V2 tie on verdict because the only strict-only rule (`PROF-001`, validity > 398 days) is designed as a MEDIUM warning; the difference shows as +1 finding, which is the intended H3 behaviour.

Per-class FP note: V1/V2 record 1 `chain` FP-class on `leaf_is_ca.pem` because the self-signed CA leaf also produces `CHAIN-001`; this is a label-design artifact, not a real-world false positive. `error_cases` stays empty because no binary verdict mismatch occurred; `error_analysis` is the fuller table.

`ponytail:` no bootstrap CI or McNemar yet; add when the fixture set grows past ~150 cases.

## GUI (tkinter, no extra dependency)

Seven tabs, offline only:

1. **Kiểm tra** — pick leaf/chain/trust/policy/hostname, run, see verdict + findings.
2. **Chứng thư** — parsed X.509 metadata.
3. **Chuỗi** — chain nodes, CA flag, trust anchor, stop reason.
4. **CT log list** — version, checksum, states, operator share, HHI (metadata only).
5. **Thực nghiệm** — reads `artifacts/summary.json`: binary metrics, runtime CV, per-class coverage.
6. **Phân tích lỗi** — reads `error_analysis`: missing/extra classes and root cause.
7. **Quy trình** — presenting/defence notes.

```powershell
python -m certverifier.gui
python -m certverifier.gui --cert data/fixtures/expired.pem --hostname expired.test
```

`--chain`, `--trust`, `--policy` and `--hostname` can preset the form. Evaluation uses the current UTC time (same as the CLI), so a fixture that is expired today fails in the GUI too. A failed run clears the previous report before showing the error, so Save JSON/HTML cannot export a stale result.

The table-building helpers are pure functions covered by `tests/test_gui_helpers.py`, so they run in CI without opening a window.

## Scope ceiling

This MVP supports PEM/DER parsing, offline chain signature/CA/path-length checks, RFC 6125-style hostname matching, YAML policy checks, deterministic JSON/escaped HTML reports, and CT metadata summary. It does not fetch live sites, build arbitrary AIA paths, perform OCSP/CRL checks, or enforce CT in a TLS client.

Sibling project: [`../project-ctgov/`](../project-ctgov/README.md) audits CT-log operator
redundancy per month (coverage 0.75, 6/24 months below 3 operators). It reads the same
verified snapshot in `docs/assets/` and shares no code with this verifier.

`ponytail:` no ML model yet; add only after labelled fixtures and rule-engine measurements are stable. If added, it goes in a **separate sibling project** (`project-triage/`) that consumes this verifier's JSON; trust decisions stay here.
