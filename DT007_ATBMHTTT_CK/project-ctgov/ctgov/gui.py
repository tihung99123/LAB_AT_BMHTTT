"""GUI tkinter cho ctgov: 3 tab, chỉ đọc snapshot offline."""
from __future__ import annotations

import argparse
import json
import sys
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from .cli import DEFAULT_SNAPSHOT
from .core import analyze, load_snapshot, risk_findings


def coverage_rows(result: dict) -> list[tuple[str, ...]]:
    cov, mmd, life = result["coverage"], result["mmd_risk"], result["lifecycle"]
    return [
        ("Operator tối thiểu / tháng", str(cov["min_operators_in_a_month"])),
        ("Operator trung bình / tháng", str(cov["mean_operators_in_a_month"])),
        ("Ngưỡng operator", str(cov["threshold"])),
        ("Tháng dưới ngưỡng", str(cov["months_below_threshold"])),
        ("Coverage score", str(cov["coverage_score"])),
        ("Tháng chỉ 1 operator", str(len(cov["single_operator_months"]))),
        ("Chuỗi tệ nhất (tháng)", str(cov["longest_single_operator_run"])),
        ("Tháng tệ nhất", cov["worst_month"]["month"]),
        ("Entry phủ trọn ít nhất một tháng", str(mmd["active_entries_in_window"])),
        ("Entry MMD > ngưỡng", str(mmd["entries_above_threshold"])),
        ("Tỷ lệ MMD chậm (%)", str(mmd["share_slow_pct"])),
        ("Số mục giao cửa sổ, kể cả một phần", str(result["mmd_any_overlap"]["active_entries_in_window"])),
        ("MMD > 1 giờ ở mẫu giao cửa sổ (%)", str(result["mmd_any_overlap"]["share_slow_pct"])),
        ("Entry readonly", str(life["readonly_entries"])),
        ("Entry retired nhưng end tương lai",
         str(len(life["retired_with_future_end"]))),
    ]


def timeline_rows(result: dict) -> list[tuple[str, ...]]:
    return [
        (m["month"], str(m["entries"]), str(m["operators"]),
         ", ".join(m["operator_names"]), str(m["hhi_operators"]))
        for m in result["timeline"]
    ]


def finding_rows(findings: list[dict]) -> list[tuple[str, ...]]:
    return [(f["code"], f["severity"], f["message"], f["evidence"], f["remediation"])
            for f in findings]


def open_benchmark():
    report = Path(__file__).resolve().parents[2] / "DT007_Benchmark.html"
    if not report.is_file():
        messagebox.showwarning("DT007", "Hãy chạy CHAY_BENCHMARK.bat ở thư mục gốc.")
        return
    webbrowser.open(report.as_uri())


class CtGovApp(ttk.Frame):
    def __init__(self, master: tk.Tk) -> None:
        super().__init__(master, padding=8)
        self.pack(fill="both", expand=True)
        self.snapshot_path = tk.StringVar(value=str(DEFAULT_SNAPSHOT))
        self.start = tk.StringVar(value="2026-01")
        self.end = tk.StringVar(value="2028-01")
        self.threshold = tk.StringVar(value="3")
        self.status = tk.StringVar(value="Sẵn sàng")

        top = ttk.Frame(self)
        top.pack(fill="x")
        ttk.Label(top, text="Snapshot").pack(side="left")
        ttk.Entry(top, textvariable=self.snapshot_path, width=70).pack(side="left", padx=4)
        ttk.Button(top, text="…", width=3, command=self._pick).pack(side="left")
        ttk.Label(top, text="Từ (YYYY-MM)").pack(side="left", padx=(10, 2))
        ttk.Entry(top, textvariable=self.start, width=10).pack(side="left")
        ttk.Label(top, text="Đến").pack(side="left", padx=(8, 2))
        ttk.Entry(top, textvariable=self.end, width=10).pack(side="left")
        ttk.Label(top, text="Ngưỡng operator").pack(side="left", padx=(8, 2))
        ttk.Entry(top, textvariable=self.threshold, width=5).pack(side="left")
        ttk.Button(top, text="Chạy", command=self.run).pack(side="left", padx=8)

        notebook = ttk.Notebook(self)
        notebook.pack(fill="both", expand=True, pady=8)
        self.coverage_tree = self._tab(notebook, "1. Coverage", ("metric", "value"), (330, 240))
        self.timeline_tree = self._tab(
            notebook, "2. Timeline", ("month", "entries", "operators", "names", "hhi"),
            (80, 70, 80, 520, 70),
        )
        self.finding_tree = self._tab(
            notebook, "3. Risk", ("code", "severity", "message", "evidence", "remediation"),
            (80, 70, 300, 300, 300),
        )
        ttk.Button(self, text="", command=open_benchmark).pack(anchor="w", pady=4)
        ttk.Label(self, textvariable=self.status, relief="sunken", anchor="w").pack(fill="x")

    def _tab(self, notebook, title, columns, widths) -> ttk.Treeview:
        frame = ttk.Frame(notebook, padding=8)
        notebook.add(frame, text=title)
        tree = ttk.Treeview(frame, columns=columns, show="headings")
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

    def _pick(self) -> None:
        path = filedialog.askopenfilename(filetypes=[("JSON", "*.json"), ("All", "*.*")])
        if path:
            self.snapshot_path.set(path)

    def run(self) -> None:
        try:
            snapshot, sha = load_snapshot(self.snapshot_path.get())
            result = analyze(snapshot, self.start.get(), self.end.get(),
                             min_operators=int(self.threshold.get()))
            findings = risk_findings(result, min_operators=int(self.threshold.get()))
        except (OSError, ValueError, KeyError) as exc:
            messagebox.showerror("Lỗi", str(exc))
            return
        self._fill(self.coverage_tree, coverage_rows(result))
        self._fill(self.timeline_tree, timeline_rows(result))
        self._fill(self.finding_tree, finding_rows(findings))
        cov = result["coverage"]
        self.status.set(
            f"{result['window']['months']} tháng · min {cov['min_operators_in_a_month']} operator "
            f"· score {cov['coverage_score']} · {len(findings)} finding · sha256={sha[:16]}…"
        )

    @staticmethod
    def _fill(tree: ttk.Treeview, rows) -> None:
        tree.delete(*tree.get_children())
        for row in rows:
            tree.insert("", "end", values=row)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ctgov.gui")
    parser.add_argument("--snapshot", default=str(DEFAULT_SNAPSHOT))
    parser.add_argument("--start", default="2026-01")
    parser.add_argument("--end", default="2028-01")
    parser.add_argument("--min-operators", default="3")
    args = parser.parse_args(argv)

    root = tk.Tk()
    root.title("DT007 — CT log governance coverage")
    root.geometry("1240x680")
    app = CtGovApp(root)
    app.snapshot_path.set(args.snapshot)
    app.start.set(args.start)
    app.end.set(args.end)
    app.threshold.set(args.min_operators)
    app.run()
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
