"""GUI tkinter cho benchmark DT007 — thay cho việc chỉ xuất HTML.

Đọc một lần chạy đã lưu (``summary.json``) và hiển thị 6 tab: Tổng quan,
Bài báo, Hiệu năng, X.509, Hạ tầng CT, Tái lập. Có thể chạy lại benchmark
ngay trong cửa sổ này; kết quả vẫn ghi ra ``runs/<mã>`` nên bản HTML tham
chiếu ở thư mục gốc không bị ghi đè.

Chạy::

    python project-benchmark/gui.py
    python project-benchmark/gui.py --json project-benchmark/runs/<mã>/summary.json
    python project-benchmark/gui.py --run --runs 20 --seed 20261206

Không thêm dependency ngoài stdlib và tkinter.
"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import queue
import sys
import threading
import tkinter as tk
import traceback
import webbrowser
from datetime import datetime, timezone
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
RUNS = HERE / "runs"
LAB = HERE / "data" / "lab200.json"
sys.path.insert(0, str(HERE))

VARIANTS = ("B0", "V1", "V2", "OPT", "V3")
LABELS = {
    "B0": "B0 · Chỉ đọc",
    "V1": "V1 · Cơ bản",
    "V2": "V2 · Gốc",
    "OPT": "V2 · Tối ưu",
    "V3": "V3 · Thêm thời hạn CA",
    "REF": "CT · Quét tuần tự",
}
STATES = ("usable", "qualified", "readonly")


# --------------------------------------------------------------- pure helpers
def latest_summary(runs: Path = RUNS) -> Path | None:
    """Trả về summary.json của lần chạy mới nhất, hoặc None."""
    found = sorted(runs.glob("*/summary.json"))
    return found[-1] if found else None


def load_summary(path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def fmt(value, digits: int = 0) -> str:
    if value is None:
        return "—"
    return f"{value:,.{digits}f}".replace(",", ".")


def pct(value, digits: int = 1) -> str:
    return "—" if value is None else f"{value * 100:.{digits}f}%"


def speed(pair: dict) -> str:
    return f"{pair['speedup']:.2f}×"


def overview_rows(data: dict) -> list[tuple[str, str, str]]:
    x, t = data["x509"]["pair"], data["ct"]["pair"]
    v2, v3 = data["extended"]["metrics"]["V2"], data["extended"]["metrics"]["V3"]
    cov = data["ct"]["result"]["coverage"]
    months = data["ct"]["result"]["window"]["months"]
    runs = data["config"]["runs"]
    return [
        ("Hệ số tốc độ X.509", speed(x),
         f"{x['wins']}/{runs} vòng nhanh hơn · CI95 {x['low']:.2f}–{x['high']:.2f}"),
        ("Hệ số tốc độ CT", speed(t),
         f"{t['wins']}/{runs} vòng nhanh hơn · CI95 {t['low']:.2f}–{t['high']:.2f}"),
        ("Ca bỏ sót V2 → V3", f"{v2['fn']} → {v3['fn']}",
         f"Trên {v3['tp'] + v3['fn']} đầu vào có lỗi"),
        ("Độ phủ CT", f"{months - cov['months_below_threshold']} / {months}",
         f"Tháng có ít nhất {cov['threshold']} nhà vận hành"),
        ("Recall V2 / V3", f"{pct(v2['recall'], 2)} / {pct(v3['recall'], 2)}",
         f"Bộ {v2['n']} ca · {v2['warnings']} PASS có cảnh báo"),
        ("Báo sai (FP) V3", f"{v3['fp']} / {v3['fp'] + v3['tn']}",
         "Ca hợp lệ bị đánh dấu lỗi"),
        ("Tháng tệ nhất", cov["worst_month"]["month"],
         f"{cov['worst_month']['operators']} operator · HHI {cov['worst_month']['hhi_operators']}"),
        ("Mã lần đo", data["config"]["id"],
         f"seed {data['config']['seed']} · {data['config']['runs']} vòng · {data['config']['raw_n']} dòng"),
    ]


def perf_rows(data: dict) -> list[tuple[str, ...]]:
    rows = []
    for part, title in (("x509", "X.509"), ("ct", "CT")):
        for key, s in data[part]["stats"].items():
            rows.append((
                title, LABELS.get(key, key), fmt(s["count"]),
                f"{s['median_ms']:.3f}", f"{s['p95_ms']:.3f}", f"{s['cpu_ms_unit']:.3f}",
                fmt(s["per_second"]), pct(s["cv_rounds"]),
            ))
    return rows


def pair_rows(data: dict) -> list[tuple[str, ...]]:
    x, t = data["x509"], data["ct"]
    rows = []
    for i, ratio in enumerate(x["pair"]["pairs"]):
        rows.append((
            str(i + 1),
            f"{x['stats']['V2']['round_mean_ms'][i]:.4f}",
            f"{x['stats']['OPT']['round_mean_ms'][i]:.4f}",
            f"{ratio:.2f}×",
            f"{t['stats']['REF']['round_mean_ms'][i]:.4f}",
            f"{t['stats']['OPT']['round_mean_ms'][i]:.4f}",
            f"{t['pair']['pairs'][i]:.2f}×",
        ))
    return rows


def metrics_rows(data: dict, dataset: str) -> list[tuple[str, ...]]:
    metrics = data[dataset]["metrics"]
    return [
        (LABELS.get(k, k), fmt(m["tp"]), fmt(m["fp"]), fmt(m["tn"]), fmt(m["fn"]),
         pct(m["precision"]), pct(m["recall"], 2), pct(m["fpr"]),
         fmt(m["warnings"]), f"{m['rule_hits']}/{m['rule_cases']}")
        for k, m in metrics.items()
    ]


def case_rows(data: dict, dataset: str, variant: str, mode: str, kind: str) -> list[tuple[str, ...]]:
    rows = []
    for case in data[dataset]["rows"]:
        if kind and case["kind"] != kind:
            continue
        got = case["results"][variant]
        keep = {
            "all": True,
            "miss": case["expected"] != got["verdict"],
            "rule": bool(case["rule"]) and case["rule"] not in got["rules"],
            "warn": got["verdict"] == "PASS" and bool(got["rules"]),
            "delta": case["results"]["V2"]["verdict"] != case["results"]["V3"]["verdict"],
        }[mode]
        if not keep:
            continue
        rows.append((
            case["id"], case["title"], case["expected"], case["rule"] or "—",
            got["verdict"], ", ".join(got["rules"]) or "—", case["results"]["V3"]["verdict"],
        ))
    return rows


def kind_choices(data: dict, dataset: str) -> list[tuple[str, str]]:
    seen: dict[str, str] = {}
    for case in data[dataset]["rows"]:
        seen.setdefault(case["kind"], case["title"])
    return sorted(seen.items())


def paper_tables(data: dict) -> dict[str, list[tuple[str, ...]]]:
    ev = data["evidence"]
    paper, ballot, result = ev["paper"], ev["ballot"], ev["result"]
    figures, fig = ev["figure_inputs"], ev["figure_results"]
    ca, browser = ballot["issuers"], ballot["consumers"]
    table2 = paper["table2"]
    vote = [
        ("CA", str(ca["yes"]), str(ca["no"]), str(ca["abstain"]), f"{result['issuer_pct']:.2f}%"),
        ("Trình duyệt", str(browser["yes"]), str(browser["no"]), str(browser["abstain"]),
         f"{result['consumer_pct']:.0f}%"),
    ]
    numbers = [
        ("SC22 · tỷ lệ CA thuận", f"{result['issuer_pct']:.2f}%",
         f"bài báo ghi {paper['sc22']['issuer_pct']}% · khớp: {result['vote_match']}"),
        ("SC22 · đề xuất thông qua", str(result["passed"]),
         f"túc số {result['quorum']} · cần 2/3 phiếu CA"),
        ("Mẫu URL · tr. 5", f"{result['sample_pct']:.4f}%",
         f"{paper['common_crawl']['returned']:,} / {paper['common_crawl']['urls']:,} URL".replace(",", ".")),
        ("Bảng 2 · tổng phiếu đủ túc số", str(result["table_total"]),
         f"{table2['both_support']} + {table2['only_browsers']} + {table2['only_cas']} + {table2['neither']}"),
        ("Bảng 2 · tỷ lệ thông qua", f"{result['pass_pct']:.2f}%",
         f"{table2['passed']} / {table2['quorum']}"),
        ("Hình 5 · tổng ba kho", str(sum(fig["stores"].values())),
         " · ".join(f"{k} {v}" for k, v in fig["stores"].items())),
        ("Hình 11 · hợp ba kho", str(fig["union"]),
         f"cả ba {fig['common']} · {fig['common_share']:.2f}%"),
        ("Desktop top-3 / mobile top-2", f"{fig['desktop_top3']}% / {fig['mobile_top2']}%",
         "Hình 3 và Hình 4"),
        ("Tăng trưởng 2017→2022", ", ".join(f"{k} +{v}" for k, v in fig["growth_points"].items()),
         "tr. 12"),
        ("Thời hạn 2017 (bài báo)", f"{paper['lifetime']['days_2017']} ngày",
         f"tranh luận {paper['lifetime']['months_debated']} tháng"),
        ("Ngưỡng strict-2026 (đồ án)", f"{data['config']['strict_days']} ngày",
         "cấu hình strict-2026.yaml"),
        ("PDF gốc", paper["pdf_sha256"][:16] + "…", paper["citation"]),
    ]
    figure_rows = []
    for brand in ("Microsoft", "Apple", "Mozilla"):
        only = [v for k, v in figures["figure_11_page_13"].items()
                if k.split("+") == [brand]]
        pair = [v for k, v in figures["figure_11_page_13"].items()
                if len(k.split("+")) == 2 and brand in k.split("+")]
        figure_rows.append((
            brand, str(only[0]), " + ".join(str(v) for v in pair),
            str(fig["common"]), str(fig["stores"][brand]),
            str(figures["figure_5_page_7"][brand]),
        ))
    return {"vote": vote, "numbers": numbers, "figures": figure_rows}


def duration_count(data: dict, days: int) -> tuple[int, int]:
    readable = [c for c in data["extended"]["rows"] if c["days"] is not None]
    return sum(c["days"] > days for c in readable), len(readable)


def month_edges(start: str, end: str) -> list[str]:
    """Mốc đầu tháng ISO từ ``YYYY-MM`` đến ``YYYY-MM`` (không gồm tháng cuối)."""
    year, month = (int(x) for x in start.split("-"))
    last_year, last_month = (int(x) for x in end.split("-"))
    edges = []
    while (year, month) < (last_year, last_month):
        edges.append(f"{year:04d}-{month:02d}-01T00:00:00Z")
        month += 1
        if month == 13:
            year, month = year + 1, 1
    edges.append(f"{last_year:04d}-{last_month:02d}-01T00:00:00Z")
    return edges


def coverage_by_month(data: dict, threshold: int, states) -> list[dict]:
    """Đếm lại độ phủ theo tháng từ ``ct.entries`` (cùng quy tắc với dashboard)."""
    window = data["ct"]["result"]["window"]
    edges = month_edges(window["start"], window["end"])
    entries = [e for e in data["ct"]["entries"] if e["state"] in states]
    rows = []
    for i in range(len(edges) - 1):
        low, high = edges[i], edges[i + 1]
        active = [e for e in entries if e["start"] <= low and e["end"] >= high]
        names = sorted({e["operator"] for e in active})
        rows.append({
            "month": low[:7], "entries": len(active), "operators": len(names),
            "names": names, "meets": len(names) >= threshold,
        })
    return rows


def coverage_summary(rows: list[dict], threshold: int) -> dict:
    months = len(rows) or 1
    below = [r for r in rows if not r["meets"]]
    worst = min(rows, key=lambda r: r["operators"]) if rows else None
    return {
        "months": len(rows),
        "meeting": len(rows) - len(below),
        "below": len(below),
        "score": (len(rows) - len(below)) / months,
        "minimum": worst["operators"] if worst else 0,
        "worst": worst["month"] if worst else "—",
        "threshold": threshold,
    }


# ---------------------------------------------------------------------- GUI
class BenchApp(ttk.Frame):
    def __init__(self, master: tk.Tk, data_path: Path | None = None) -> None:
        super().__init__(master, padding=8)
        self.pack(fill="both", expand=True)
        self.root = master
        self.data: dict = {}
        self.path_var = tk.StringVar(value=str(data_path or ""))
        self.status = tk.StringVar(value="Sẵn sàng")
        self.runs_var = tk.StringVar(value="20")
        self.seed_var = tk.StringVar(value="20261206")
        self.out_var = tk.StringVar(value="")
        self.days_var = tk.StringVar(value="398")
        self.threshold_var = tk.StringVar(value="3")
        self.dataset_var = tk.StringVar(value="extended")
        self.variant_var = tk.StringVar(value="V2")
        self.filter_var = tk.StringVar(value="delta")
        self.kind_var = tk.StringVar(value="")
        self.state_vars = {s: tk.BooleanVar(value=True) for s in STATES}
        self.cards: dict[str, tuple[tk.StringVar, tk.StringVar]] = {}

        self._build_top()
        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, pady=(8, 0))
        self._build_overview()
        self._build_paper()
        self._build_perf()
        self._build_x509()
        self._build_ct()
        self._build_method()
        ttk.Label(self, textvariable=self.status, relief="sunken", anchor="w").pack(
            fill="x", pady=(8, 0))

    # -- khung chung
    def _build_top(self) -> None:
        top = ttk.Frame(self)
        top.pack(fill="x")
        ttk.Label(top, text="summary.json").pack(side="left")
        ttk.Entry(top, textvariable=self.path_var, width=64).pack(side="left", padx=4)
        ttk.Button(top, text="…", width=3, command=self._pick).pack(side="left")
        ttk.Button(top, text="Tải lại", command=self.reload).pack(side="left", padx=4)
        ttk.Button(top, text="Mở HTML", command=self.open_html).pack(side="left")
        ttk.Button(top, text="Chạy benchmark", command=lambda: self.notebook.select(5)).pack(
            side="right")

    @staticmethod
    def _tree(parent, columns, widths, height: int = 12) -> ttk.Treeview:
        frame = ttk.Frame(parent)
        frame.pack(fill="both", expand=True)
        tree = ttk.Treeview(frame, columns=columns, show="headings", height=height)
        for col, width in zip(columns, widths):
            tree.heading(col, text=col)
            tree.column(col, width=width, anchor="w")
        vbar = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        hbar = ttk.Scrollbar(frame, orient="horizontal", command=tree.xview)
        tree.configure(yscrollcommand=vbar.set, xscrollcommand=hbar.set)
        tree.pack(side="top", fill="both", expand=True)
        vbar.pack(side="right", fill="y")
        hbar.pack(side="bottom", fill="x")
        return tree

    @staticmethod
    def _fill(tree: ttk.Treeview, rows) -> None:
        tree.delete(*tree.get_children())
        for row in rows:
            tree.insert("", "end", values=row)

    def _tab(self, title: str) -> ttk.Frame:
        frame = ttk.Frame(self.notebook, padding=8)
        self.notebook.add(frame, text=title)
        return frame

    # -- tab 1
    def _build_overview(self) -> None:
        frame = self._tab("1. Tổng quan")
        cards = ttk.Frame(frame)
        cards.pack(fill="x", pady=(0, 8))
        for col, (key, title) in enumerate([
            ("x509", "Hệ số tốc độ X.509"), ("ct", "Hệ số tốc độ CT"),
            ("fn", "Ca bỏ sót V2 → V3"), ("cov", "Độ phủ CT"),
        ]):
            box = ttk.Frame(cards, padding=8, relief="groove")
            box.grid(row=0, column=col, sticky="nsew", padx=(0 if col == 0 else 6, 0))
            cards.columnconfigure(col, weight=1)
            ttk.Label(box, text=title).pack(anchor="w")
            value = tk.StringVar(value="—")
            note = tk.StringVar(value="")
            ttk.Label(box, textvariable=value, font=("Segoe UI", 20, "bold")).pack(anchor="w")
            ttk.Label(box, textvariable=note, wraplength=240).pack(anchor="w")
            self.cards[key] = (value, note)
        self.overview_tree = self._tree(
            frame, ("mục", "giá trị", "ghi chú"), (240, 160, 620), height=14)

    # -- tab 2
    def _build_paper(self) -> None:
        frame = self._tab("2. Bài báo")
        ttk.Label(frame, text="Biểu quyết SC22 (CA/Browser Forum)").pack(anchor="w")
        self.vote_tree = self._tree(
            frame, ("nhóm", "thuận", "chống", "trắng", "tỷ lệ thuận"), (160, 80, 80, 80, 120),
            height=3)
        ttk.Label(frame, text="Đối chiếu từng đại lượng").pack(anchor="w", pady=(8, 0))
        self.paper_tree = self._tree(
            frame, ("đại lượng", "giá trị", "ghi chú"), (280, 160, 620), height=12)
        ttk.Label(frame, text="Hình 5 và Hình 11 (nhóm thương hiệu CA)").pack(
            anchor="w", pady=(8, 0))
        self.figure_tree = self._tree(
            frame, ("kho gốc", "chỉ kho này", "giao với kho khác", "cả ba", "tổng H11", "H5"),
            (140, 110, 180, 80, 100, 80), height=4)
        bar = ttk.Frame(frame)
        bar.pack(fill="x", pady=(8, 0))
        ttk.Label(bar, text="Thử ngưỡng thời hạn (ngày)").pack(side="left")
        ttk.Spinbox(bar, from_=60, to=950, increment=1, width=8,
                    textvariable=self.days_var, command=self._fill_duration).pack(
            side="left", padx=6)
        ttk.Button(bar, text="Tính", command=self._fill_duration).pack(side="left")
        self.duration_var = tk.StringVar(value="")
        ttk.Label(bar, textvariable=self.duration_var).pack(side="left", padx=12)

    # -- tab 3
    def _build_perf(self) -> None:
        frame = self._tab("3. Hiệu năng")
        ttk.Label(frame, text="Kết quả theo phiên bản").pack(anchor="w")
        self.perf_tree = self._tree(
            frame, ("tác vụ", "phiên bản", "lượt đo", "trung vị (ms)", "p95 (ms)",
                    "CPU (ms/lượt)", "lượt/giây", "CV vòng"),
            (80, 180, 90, 110, 90, 120, 100, 90), height=8)
        ttk.Label(frame, text="Chi tiết từng cặp vòng").pack(anchor="w", pady=(8, 0))
        self.pair_tree = self._tree(
            frame, ("vòng", "V2 gốc (ms)", "V2 tối ưu (ms)", "hệ số X.509",
                    "CT gốc (ms)", "CT tối ưu (ms)", "hệ số CT"),
            (60, 120, 130, 110, 120, 130, 100), height=14)

    # -- tab 4
    def _build_x509(self) -> None:
        frame = self._tab("4. X.509")
        controls = ttk.Frame(frame)
        controls.pack(fill="x")
        ttk.Label(controls, text="Bộ thử").pack(side="left")
        dataset = ttk.Combobox(controls, textvariable=self.dataset_var, width=26, state="readonly",
                               values=("extended", "original"))
        dataset.pack(side="left", padx=(4, 12))
        dataset.bind("<<ComboboxSelected>>", lambda _e: self._fill_x509())
        ttk.Label(controls, text="Phiên bản").pack(side="left")
        variant = ttk.Combobox(controls, textvariable=self.variant_var, width=22, state="readonly",
                               values=VARIANTS)
        variant.pack(side="left", padx=(4, 12))
        variant.bind("<<ComboboxSelected>>", lambda _e: self._fill_x509_cases())
        ttk.Label(controls, text="Hiển thị").pack(side="left")
        mode = ttk.Combobox(controls, textvariable=self.filter_var, width=22, state="readonly",
                            values=("delta", "all", "miss", "rule", "warn"))
        mode.pack(side="left", padx=(4, 12))
        mode.bind("<<ComboboxSelected>>", lambda _e: self._fill_x509_cases())
        ttk.Label(controls, text="Tình huống").pack(side="left")
        self.kind_box = ttk.Combobox(controls, textvariable=self.kind_var, width=30,
                                     state="readonly")
        self.kind_box.pack(side="left", padx=4)
        self.kind_box.bind("<<ComboboxSelected>>", lambda _e: self._fill_x509_cases())

        self.metrics_tree = self._tree(
            frame, ("phiên bản", "TP", "FP", "TN", "FN", "precision", "recall", "FPR",
                    "PASS có cảnh báo", "đúng mã"),
            (180, 60, 60, 60, 60, 90, 80, 70, 130, 90), height=6)
        self.case_count = tk.StringVar(value="")
        ttk.Label(frame, textvariable=self.case_count).pack(anchor="w", pady=(8, 0))
        self.case_tree = self._tree(
            frame, ("mã ca", "tình huống", "nhãn", "mã kỳ vọng", "kết luận", "mã thực tế", "V3"),
            (110, 240, 80, 120, 90, 220, 80), height=14)

    # -- tab 5
    def _build_ct(self) -> None:
        frame = self._tab("5. Hạ tầng CT")
        controls = ttk.Frame(frame)
        controls.pack(fill="x")
        ttk.Label(controls, text="Ngưỡng nhà vận hành").pack(side="left")
        ttk.Spinbox(controls, from_=1, to=12, width=5, textvariable=self.threshold_var,
                    command=self._fill_ct).pack(side="left", padx=(4, 12))
        for state in STATES:
            ttk.Checkbutton(controls, text=state, variable=self.state_vars[state],
                            command=self._fill_ct).pack(side="left", padx=4)
        ttk.Button(controls, text="Khôi phục mặc định", command=self._reset_ct).pack(
            side="left", padx=12)
        self.ct_summary = tk.StringVar(value="")
        ttk.Label(frame, textvariable=self.ct_summary, justify="left").pack(
            fill="x", pady=(8, 0))
        self.month_tree = self._tree(
            frame, ("tháng", "entry", "operator", "đạt ngưỡng", "tên nhà vận hành"),
            (90, 70, 80, 100, 620), height=12)
        ttk.Label(frame, text="Risk findings (ngưỡng 3, mọi trạng thái)").pack(
            anchor="w", pady=(8, 0))
        self.finding_tree = self._tree(
            frame, ("mã", "mức", "mô tả", "bằng chứng", "khắc phục"),
            (80, 70, 300, 300, 300), height=4)

    # -- tab 6
    def _build_method(self) -> None:
        frame = self._tab("6. Tái lập")
        left = ttk.Frame(frame)
        left.pack(side="left", fill="both", expand=True)
        right = ttk.Frame(frame)
        right.pack(side="left", fill="both", expand=True, padx=(12, 0))

        ttk.Label(left, text="Môi trường đo").pack(anchor="w")
        self.env_tree = self._tree(left, ("thành phần", "giá trị"), (180, 420), height=10)
        ttk.Label(left, text="Nguồn và SHA-256").pack(anchor="w", pady=(8, 0))
        self.source_tree = self._tree(left, ("nguồn", "SHA-256"), (200, 400), height=8)

        ttk.Label(right, text="Chạy lại benchmark").pack(anchor="w")
        form = ttk.Frame(right)
        form.pack(fill="x", pady=4)
        for row, (label, var, width) in enumerate([
            ("Số vòng (chẵn 4–100)", self.runs_var, 10),
            ("Seed", self.seed_var, 14),
            ("Thư mục ra (trống = tự sinh)", self.out_var, 34),
        ]):
            ttk.Label(form, text=label, width=26).grid(row=row, column=0, sticky="w", pady=2)
            ttk.Entry(form, textvariable=var, width=width).grid(row=row, column=1, sticky="w")
        self.run_btn = ttk.Button(right, text="Chạy benchmark", command=self.start_run)
        self.run_btn.pack(anchor="w", pady=6)
        ttk.Label(right, text="Nhật ký").pack(anchor="w")
        log_frame = ttk.Frame(right)
        log_frame.pack(fill="both", expand=True)
        self.log = tk.Text(log_frame, height=14, wrap="none")
        vbar = ttk.Scrollbar(log_frame, orient="vertical", command=self.log.yview)
        self.log.configure(yscrollcommand=vbar.set)
        self.log.pack(side="left", fill="both", expand=True)
        vbar.pack(side="right", fill="y")

    # -- nạp dữ liệu
    def _pick(self) -> None:
        path = filedialog.askopenfilename(
            initialdir=str(RUNS), filetypes=[("summary.json", "*.json"), ("Tất cả", "*.*")])
        if path:
            self.load(Path(path))

    def reload(self) -> None:
        if self.path_var.get():
            self.load(Path(self.path_var.get()))

    def open_html(self) -> None:
        if not self.path_var.get():
            return
        report = Path(self.path_var.get()).parent / "DT007_Benchmark.html"
        if report.is_file():
            webbrowser.open(report.as_uri())
        else:
            messagebox.showinfo("DT007", f"Không thấy {report.name} cạnh summary.json.")

    def load(self, path: Path) -> None:
        try:
            data = load_summary(path)
        except (OSError, ValueError) as exc:
            messagebox.showerror("DT007", f"Không đọc được {path}:\n{exc}")
            return
        self.data = data
        self.path_var.set(str(path))
        self._fill_overview()
        self._fill_paper()
        self._fill_perf()
        self._fill_x509()
        self._fill_ct()
        self._fill_method()
        self.status.set(
            f"{data['config']['id']} · {data['config']['runs']} vòng · "
            f"seed {data['config']['seed']} · {data['config']['raw_n']} dòng đo")

    def _fill_overview(self) -> None:
        data = self.data
        x, t = data["x509"]["pair"], data["ct"]["pair"]
        v2, v3 = data["extended"]["metrics"]["V2"], data["extended"]["metrics"]["V3"]
        cov = data["ct"]["result"]["coverage"]
        months = data["ct"]["result"]["window"]["months"]
        values = {
            "x509": (speed(x), f"{x['wins']}/{data['config']['runs']} vòng nhanh hơn"),
            "ct": (speed(t), f"{t['wins']}/{data['config']['runs']} vòng nhanh hơn"),
            "fn": (f"{v2['fn']} → {v3['fn']}", f"trên {v3['tp'] + v3['fn']} ca có lỗi"),
            "cov": (f"{months - cov['months_below_threshold']} / {months}",
                    f"ngưỡng {cov['threshold']} operator"),
        }
        for key, (value, note) in values.items():
            self.cards[key][0].set(value)
            self.cards[key][1].set(note)
        self._fill(self.overview_tree, overview_rows(data))

    def _fill_paper(self) -> None:
        tables = paper_tables(self.data)
        self._fill(self.vote_tree, tables["vote"])
        self._fill(self.paper_tree, tables["numbers"])
        self._fill(self.figure_tree, tables["figures"])
        self._fill_duration()

    def _fill_duration(self) -> None:
        try:
            days = int(self.days_var.get())
        except ValueError:
            self.duration_var.set("Ngưỡng phải là số nguyên.")
            return
        count, total = duration_count(self.data, days)
        self.duration_var.set(
            f"{count}/{total} chứng thư ({pct(count / total if total else 0)}) "
            f"có thời hạn dài hơn {days} ngày → PROF-001")

    def _fill_perf(self) -> None:
        self._fill(self.perf_tree, perf_rows(self.data))
        self._fill(self.pair_tree, pair_rows(self.data))

    def _fill_x509(self) -> None:
        dataset = self.dataset_var.get()
        self._fill(self.metrics_tree, metrics_rows(self.data, dataset))
        choices = [("", "Tất cả")] + kind_choices(self.data, dataset)
        self.kind_box.configure(values=[f"{k}|{t}" for k, t in choices])
        self.kind_var.set("")
        self._fill_x509_cases()

    def _fill_x509_cases(self) -> None:
        dataset = self.dataset_var.get()
        kind = self.kind_var.get().split("|", 1)[0] if self.kind_var.get() else ""
        rows = case_rows(self.data, dataset, self.variant_var.get(),
                         self.filter_var.get(), kind)
        self._fill(self.case_tree, rows)
        total = len(self.data[dataset]["rows"])
        self.case_count.set(f"{len(rows)} / {total} ca · bộ {dataset}")

    def _reset_ct(self) -> None:
        self.threshold_var.set("3")
        for var in self.state_vars.values():
            var.set(True)
        self._fill_ct()

    def _fill_ct(self) -> None:
        try:
            threshold = int(self.threshold_var.get())
        except ValueError:
            self.ct_summary.set("Ngưỡng phải là số nguyên.")
            return
        states = [s for s, var in self.state_vars.items() if var.get()]
        if not states:
            self.ct_summary.set("Chọn ít nhất một trạng thái.")
            self._fill(self.month_tree, [])
            return
        rows = coverage_by_month(self.data, threshold, states)
        summary = coverage_summary(rows, threshold)
        result = self.data["ct"]["result"]
        mmd = result["mmd_risk"]
        self.ct_summary.set(
            f"Bản CT v{self.data['ct']['version']} · {len(self.data['ct']['entries'])} mục · "
            f"{result['operators_total']} nhà vận hành · trạng thái {', '.join(states)}\n"
            f"Độ phủ {summary['meeting']}/{summary['months']} tháng "
            f"({pct(summary['score'])}) · thấp nhất {summary['minimum']} operator "
            f"ở {summary['worst']} · MMD > 1 giờ: "
            f"{mmd['entries_above_threshold']}/{mmd['active_entries_in_window']} "
            f"({mmd['share_slow_pct']}%)\n{result['disclaimer']}")
        self._fill(self.month_tree, [
            (r["month"], r["entries"], r["operators"], "có" if r["meets"] else "không",
             ", ".join(r["names"]) or "—")
            for r in rows
        ])
        self._fill(self.finding_tree, [
            (f["code"], f["severity"], f["message"], f["evidence"], f["remediation"])
            for f in result["findings"]
        ])

    def _fill_method(self) -> None:
        data = self.data
        env = data["environment"]
        self._fill(self.env_tree, [
            ("Hệ điều hành", env["platform"]),
            ("Bộ xử lý", env["cpu"]),
            ("CPU logic", str(env["logical_cpus"])),
            ("Python", env["python"]),
            ("Thư viện", " · ".join(f"{k} {v}" for k, v in env["versions"].items())),
            ("Thư viện mật mã", env["openssl"]),
            ("Thời điểm đo (UTC)", data["config"]["started"]),
            ("Xác minh tại (UTC)", data["config"]["at"]),
            ("Số vòng · seed", f"{data['config']['runs']} · {data['config']['seed']}"),
            ("Dòng thời gian đo", fmt(data["config"]["raw_n"])),
            ("OpenSSL đối chiếu", data["oracle"]["status"]),
        ])
        sources = [
            ("PDF bài báo", data["evidence"]["paper"]["pdf_sha256"]),
            (f"Google CT v{data['ct']['version']}", data["ct"]["sha256"]),
            ("Lab 200", data["config"]["dataset_sha256"]),
        ]
        sources += [(LABELS.get(k, k), v) for k, v in data["config"]["policies"].items()]
        self._fill(self.source_tree, sources)

    # -- chạy lại
    def start_run(self) -> None:
        try:
            runs = int(self.runs_var.get())
            seed = int(self.seed_var.get())
        except ValueError:
            messagebox.showerror("DT007", "Số vòng và seed phải là số nguyên.")
            return
        if not (4 <= runs <= 100 and runs % 2 == 0):
            messagebox.showerror("DT007", "Chọn số vòng chẵn từ 4 đến 100.")
            return
        out = self.out_var.get().strip()
        destination = Path(out) if out else RUNS / datetime.now(timezone.utc).strftime(
            "%Y%m%d-%H%M%S-%fZ")
        if not destination.is_absolute():
            destination = ROOT / destination
        if destination.exists():
            messagebox.showerror("DT007", f"Thư mục đã có:\n{destination}")
            return
        self.log.delete("1.0", "end")
        self.run_btn.state(["disabled"])
        self.status.set("Đang chạy benchmark…")
        events: queue.Queue = queue.Queue()

        def worker() -> None:
            class Tee(io.TextIOBase):
                def write(self, text: str) -> int:
                    events.put(("log", text))
                    return len(text)

            try:
                import run  # noqa: PLC0415 - nạp muộn để cửa sổ mở nhanh
                with contextlib.redirect_stdout(Tee()):
                    report = run.execute(runs, seed, LAB, destination)
                events.put(("done", report))
            except Exception:  # noqa: BLE001 - hiển thị mọi lỗi cho người dùng
                events.put(("error", traceback.format_exc()))

        threading.Thread(target=worker, daemon=True).start()
        self.root.after(80, self._poll, events)

    def _poll(self, events: queue.Queue) -> None:
        try:
            while True:
                kind, payload = events.get_nowait()
                if kind == "log":
                    self.log.insert("end", payload)
                    self.log.see("end")
                elif kind == "done":
                    self.run_btn.state(["!disabled"])
                    self.load(payload.parent / "summary.json")
                    self.notebook.select(0)
                    self.status.set(f"Xong · {payload.parent.name}")
                    return
                else:
                    self.run_btn.state(["!disabled"])
                    self.log.insert("end", payload)
                    self.log.see("end")
                    self.status.set("Lỗi khi chạy")
                    messagebox.showerror("DT007", payload.strip().splitlines()[-1])
                    return
        except queue.Empty:
            pass
        self.root.after(80, self._poll, events)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="benchmark.gui", description=__doc__)
    parser.add_argument("--json", type=Path, help="summary.json cần mở")
    parser.add_argument("--run", action="store_true", help="Chạy benchmark ngay khi mở")
    parser.add_argument("--runs", type=int, default=20)
    parser.add_argument("--seed", type=int, default=20261206)
    args = parser.parse_args(argv)

    path = args.json or latest_summary()
    root = tk.Tk()
    root.title("DT007 — Benchmark WebPKI (GUI)")
    root.geometry("1320x760")
    app = BenchApp(root, path)
    app.runs_var.set(str(args.runs))
    app.seed_var.set(str(args.seed))
    if path:
        app.load(path)
    else:
        app.status.set("Chưa có lần chạy nào trong project-benchmark/runs.")
    if args.run:
        root.after(300, app.start_run)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
