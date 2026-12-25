"""GUI tkinter để trình bày verifier: 6 tab, không thêm dependency.

Chạy:  python -m certverifier.gui
Hoặc:  python -m certverifier.gui --cert data/fixtures/expired.pem --hostname expired.test
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys
import tkinter as tk
import webbrowser
from datetime import datetime, timezone
from tkinter import filedialog, messagebox, ttk

import yaml

from .ct_metadata import load_snapshot, summarize
from .decision import evaluate
from .parse_x509 import ParseError, load_pem_certificates
from .policy import load_policy

ROOT = pathlib.Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "data" / "fixtures"
CONFIGS = ROOT / "configs"
ARTIFACTS = ROOT / "artifacts"
CT_SNAPSHOT = ROOT.parent / "docs" / "assets" / "log_list_v3_snapshot_20261206.json"

VERDICT_COLORS = {
    "PASS": "#1a7f37",
    "FAIL": "#cf222e",
    "INDETERMINATE": "#9a6700",
    "ERROR": "#6e7781",
}


# ---------------------------------------------------------------- pure helpers
def format_verdict(report) -> str:
    return report.verdict.value


def findings_rows(report) -> list[tuple[str, ...]]:
    """Rows cho bảng Findings; thuần dữ liệu để test được không cần GUI."""
    return [
        (f.rule_id, f.severity.value, f.category, f.message, f.evidence, f.remediation, f.source)
        for f in report.sorted_findings()
    ]


def chain_rows(report) -> list[tuple[str, ...]]:
    if not report.chain:
        return []
    return [
        (str(i + 1), n.subject, n.fingerprint_sha256[:16], "yes" if n.is_ca else "no",
         "yes" if n.trusted else "no")
        for i, n in enumerate(report.chain.nodes)
    ]


def ct_operator_rows(snapshot: dict) -> list[tuple[str, ...]]:
    summary = summarize(snapshot)
    total = summary["entries"] or 1
    return [
        (op, str(count), f"{count / total * 100:.1f}%")
        for op, count in summary["operator_entries"].items()
    ]


def metrics_rows(summary_path: pathlib.Path) -> list[tuple[str, ...]]:
    data = json.loads(summary_path.read_text(encoding="utf-8"))
    rows = []
    for variant, m in data["metrics"].items():
        rows.append((
            variant, str(m["n"]), f"{m['precision']:.2f}", f"{m['recall']:.2f}",
            f"{m['fpr']:.2f}", f"{m['fnr']:.2f}", f"{m['balanced_accuracy']:.2f}",
            f"{m['median_runtime_ms']:.3f}", f"{m.get('cv_runtime', 0):.4f}",
            str(m.get("total_findings", "")),
        ))
    return rows


def per_class_rows(summary_path: pathlib.Path) -> list[tuple[str, ...]]:
    data = json.loads(summary_path.read_text(encoding="utf-8"))
    rows = []
    for variant, m in data["metrics"].items():
        for cls, c in m.get("per_class", {}).items():
            cov = c.get("coverage")
            rows.append((
                variant, cls, str(c["n"]), str(c["tp"]), str(c["fn"]), str(c["fp"]),
                "—" if cov is None else f"{cov:.2f}",
            ))
    return rows


def error_rows(summary_path: pathlib.Path) -> list[tuple[str, ...]]:
    data = json.loads(summary_path.read_text(encoding="utf-8"))
    return [
        (e["variant"], e["fixture"], e["got_verdict"],
         ",".join(e["missing_classes"]) or "—",
         ",".join(e["extra_classes"]) or "—", e["root_cause"])
        for e in data.get("error_analysis", [])
    ]


# ---------------------------------------------------------------------- GUI
def open_benchmark():
    report = ROOT.parent / "DT007_Benchmark.html"
    if not report.is_file():
        messagebox.showwarning("DT007", "Hãy chạy CHAY_BENCHMARK.bat ở thư mục gốc.")
        return
    webbrowser.open(report.as_uri())


class VerifierApp(ttk.Frame):
    def __init__(self, master: tk.Tk) -> None:
        super().__init__(master, padding=8)
        self.pack(fill="both", expand=True)
        self.report = None

        self.cert_var = tk.StringVar(value=str(FIXTURES / "valid.pem"))
        self.chain_var = tk.StringVar(value=str(FIXTURES / "chain_valid.pem"))
        self.trust_var = tk.StringVar(value=str(FIXTURES / "trust_root.pem"))
        self.host_var = tk.StringVar(value="valid.test")
        self.policy_var = tk.StringVar(value=str(CONFIGS / "strict-2026.yaml"))
        self.verdict_var = tk.StringVar(value="—")

        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True)
        self._build_evaluate_tab()
        self._build_cert_tab()
        self._build_chain_tab()
        self._build_ct_tab()
        self._build_experiment_tab()
        self._build_error_tab()
        # self._build_workflow_tab()
        self.status = tk.StringVar(value="Sẵn sàng")
        ttk.Label(self, textvariable=self.status, relief="sunken", anchor="w").pack(
            fill="x", pady=(8, 0)
        )

    # -- tab 1: evaluate
    def _build_evaluate_tab(self) -> None:
        frame = ttk.Frame(self.notebook, padding=8)
        self.notebook.add(frame, text="1. Kiểm tra")

        form = ttk.Frame(frame)
        form.pack(fill="x")
        for row, (label, var, picker) in enumerate([
            ("Certificate (leaf)", self.cert_var, "file"),
            ("Chain (intermediates)", self.chain_var, "file"),
            ("Trust anchors", self.trust_var, "file"),
            ("Policy (YAML)", self.policy_var, "yaml"),
        ]):
            ttk.Label(form, text=label, width=22).grid(row=row, column=0, sticky="w", pady=2)
            ttk.Entry(form, textvariable=var, width=70).grid(row=row, column=1, sticky="we", pady=2)
            ttk.Button(form, text="…", width=3,
                       command=lambda v=var, k=picker: self._pick(v, k)).grid(row=row, column=2, padx=4)
        ttk.Label(form, text="Hostname", width=22).grid(row=4, column=0, sticky="w", pady=2)
        ttk.Entry(form, textvariable=self.host_var, width=70).grid(row=4, column=1, sticky="we", pady=2)
        form.columnconfigure(1, weight=1)

        buttons = ttk.Frame(frame)
        buttons.pack(fill="x", pady=8)
        ttk.Button(buttons, text="Chạy kiểm tra", command=self.run_evaluate).pack(side="left")
        ttk.Button(buttons, text="Lưu JSON", command=lambda: self._save("json")).pack(side="left", padx=6)
        ttk.Button(buttons, text="Lưu HTML", command=lambda: self._save("html")).pack(side="left")
        ttk.Button(buttons, text="", command=open_benchmark).pack(side="left", padx=6)
        self.verdict_label = ttk.Label(buttons, textvariable=self.verdict_var,
                                       font=("Segoe UI", 16, "bold"))
        self.verdict_label.pack(side="right", padx=8)

        self.findings_tree = self._make_tree(
            frame,
            ("rule_id", "severity", "category", "message", "evidence", "remediation", "source"),
            (90, 80, 90, 300, 220, 220, 160),
        )

    # -- tab 2: certificate
    def _build_cert_tab(self) -> None:
        frame = ttk.Frame(self.notebook, padding=8)
        self.notebook.add(frame, text="2. Chứng thư")
        self.cert_tree = ttk.Treeview(frame, columns=("field", "value"), show="headings")
        self.cert_tree.heading("field", text="Trường")
        self.cert_tree.heading("value", text="Giá trị")
        self.cert_tree.column("field", width=220)
        self.cert_tree.column("value", width=760)
        self._attach_scroll(frame, self.cert_tree)

    # -- tab 3: chain
    def _build_chain_tab(self) -> None:
        frame = ttk.Frame(self.notebook, padding=8)
        self.notebook.add(frame, text="3. Chuỗi")
        self.chain_tree = self._make_tree(
            frame,
            ("level", "subject", "fingerprint16", "is_ca", "trusted"),
            (60, 520, 200, 80, 80),
        )
        self.chain_reason = tk.StringVar(value="")
        ttk.Label(frame, textvariable=self.chain_reason).pack(fill="x", pady=(6, 0))

    # -- tab 4: CT log list
    def _build_ct_tab(self) -> None:
        frame = ttk.Frame(self.notebook, padding=8)
        self.notebook.add(frame, text="4. CT log list")
        self.ct_info = tk.StringVar(value="Bấm 'Tải thống kê' để đọc snapshot.")
        ttk.Label(frame, textvariable=self.ct_info, justify="left").pack(fill="x")
        ttk.Button(frame, text="Tải thống kê", command=self.load_ct).pack(anchor="w", pady=6)
        self.ct_tree = self._make_tree(frame, ("operator", "entries", "share"), (260, 100, 100))

    # -- tab 5: experiments
    def _build_experiment_tab(self) -> None:
        frame = ttk.Frame(self.notebook, padding=8)
        self.notebook.add(frame, text="5. Thực nghiệm")
        ttk.Button(frame, text="Đọc artifacts/summary.json", command=self.load_metrics).pack(anchor="w")
        self.metrics_info = tk.StringVar(value="Chưa đọc.")
        ttk.Label(frame, textvariable=self.metrics_info).pack(fill="x", pady=6)
        self.metrics_tree = self._make_tree(
            frame,
            ("variant", "n", "precision", "recall", "fpr", "fnr", "bal_acc",
             "median_ms", "cv", "findings"),
            (80, 50, 80, 80, 60, 60, 80, 90, 70, 80),
        )
        ttk.Label(frame, text="Coverage theo lớp lỗi").pack(fill="x", pady=(8, 0))
        self.per_class_tree = self._make_tree(
            frame,
            ("variant", "class", "n", "tp", "fn", "fp", "coverage"),
            (80, 180, 50, 50, 50, 50, 80),
        )

    # -- tab 6: error analysis
    def _build_error_tab(self) -> None:
        frame = ttk.Frame(self.notebook, padding=8)
        self.notebook.add(frame, text="6. Phân tích lỗi")
        ttk.Button(frame, text="Đọc artifacts/summary.json", command=self.load_metrics).pack(anchor="w")
        self.error_tree = self._make_tree(
            frame,
            ("variant", "fixture", "verdict", "missing", "extra", "root_cause"),
            (70, 180, 80, 160, 160, 420),
        )

    # -- tab 7: workflow (để trình bày)
    # def _build_workflow_tab(self) -> None:
    #     frame = ttk.Frame(self.notebook, padding=8)
    #     self.notebook.add(frame, text="7. Quy trình")
    #     text = tk.Text(frame, wrap="word", height=30)
    #     text.pack(fill="both", expand=True)
    #     text.insert("1.0", _WORKFLOW_TEXT)
    #     text.configure(state="disabled")

    # -- helpers
    def _make_tree(self, parent, columns, widths) -> ttk.Treeview:
        tree = ttk.Treeview(parent, columns=columns, show="headings")
        for col, width in zip(columns, widths):
            tree.heading(col, text=col)
            tree.column(col, width=width, anchor="w")
        self._attach_scroll(parent, tree)
        return tree

    @staticmethod
    def _attach_scroll(parent, tree: ttk.Treeview) -> None:
        vbar = ttk.Scrollbar(parent, orient="vertical", command=tree.yview)
        hbar = ttk.Scrollbar(parent, orient="horizontal", command=tree.xview)
        tree.configure(yscrollcommand=vbar.set, xscrollcommand=hbar.set)
        tree.pack(side="top", fill="both", expand=True)
        vbar.pack(side="right", fill="y")
        hbar.pack(side="bottom", fill="x")

    def _pick(self, var: tk.StringVar, kind: str) -> None:
        if kind == "yaml":
            path = filedialog.askopenfilename(filetypes=[("YAML", "*.yaml"), ("All", "*.*")])
        else:
            path = filedialog.askopenfilename(filetypes=[("PEM", "*.pem"), ("All", "*.*")])
        if path:
            var.set(path)

    # -- actions
    def run_evaluate(self) -> None:
        self.report = None
        try:
            policy, name, sha = load_policy(self.policy_var.get())
            intermediates = load_pem_certificates(pathlib.Path(self.chain_var.get()).read_bytes())
            anchors = load_pem_certificates(pathlib.Path(self.trust_var.get()).read_bytes())
            report = evaluate(
                pathlib.Path(self.cert_var.get()).read_bytes(),
                intermediates=intermediates,
                trust_anchors=anchors,
                hostname=self.host_var.get() or None,
                policy=policy,
                policy_name=name,
                policy_sha256=sha,
                now=datetime.now(timezone.utc),
            )
        except (ParseError, OSError, ValueError, yaml.YAMLError) as exc:
            self.verdict_var.set("—")
            self.status.set("Lỗi đầu vào")
            messagebox.showerror("Lỗi", str(exc))
            return

        self.report = report
        verdict = format_verdict(report)
        self.verdict_var.set(verdict)
        self.verdict_label.configure(foreground=VERDICT_COLORS.get(verdict, "#000000"))
        self._fill(self.findings_tree, findings_rows(report))
        self._fill(self.cert_tree, list(report.certificate.to_dict().items()) if report.certificate else [])
        self._fill(self.chain_tree, chain_rows(report))
        self.chain_reason.set(f"Chain: {report.chain.reason if report.chain else 'n/a'}")
        self.status.set(
            f"{verdict} · {len(report.findings)} finding · {report.runtime_ms:.3f} ms "
            f"· policy={report.policy_name}"
        )

    def load_ct(self) -> None:
        if not CT_SNAPSHOT.exists():
            messagebox.showerror("Thiếu file", f"Không thấy {CT_SNAPSHOT}")
            return
        snapshot, sha = load_snapshot(CT_SNAPSHOT)
        summary = summarize(snapshot)
        self.ct_info.set(
            f"version {summary['payload_version']} · {summary['log_list_timestamp']} · "
            f"{summary['operators']} operator · {summary['entries']} entry · "
            f"states={summary['states']} · HHI(entries)={summary['hhi_over_entries']} · "
            f"top1={summary['top1_share_pct']}% top3={summary['top3_share_pct']}%\n"
            f"sha256={sha}\n\n{summary['disclaimer']}"
        )
        self._fill(self.ct_tree, ct_operator_rows(snapshot))
        self.status.set("Đã đọc CT snapshot")

    def load_metrics(self) -> None:
        path = ARTIFACTS / "summary.json"
        if not path.exists():
            messagebox.showerror("Thiếu file", "Chạy scripts/run_experiments.py trước.")
            return
        data = json.loads(path.read_text(encoding="utf-8"))
        self.metrics_info.set(
            f"seed={data['seed']} · runs={data['runs']} · {data['generated_at']} · "
            f"mismatches={len(data.get('error_cases', []))}"
        )
        self._fill(self.metrics_tree, metrics_rows(path))
        self._fill(self.per_class_tree, per_class_rows(path))
        self._fill(self.error_tree, error_rows(path))
        self.status.set("Đã đọc summary.json")

    def _save(self, kind: str) -> None:
        if self.report is None:
            messagebox.showinfo("Chưa có kết quả", "Chạy kiểm tra trước.")
            return
        from .report import write_html, write_json

        path = filedialog.asksaveasfilename(defaultextension=f".{kind}")
        if not path:
            return
        if kind == "json":
            write_json(self.report, path)
        else:
            write_html(self.report, path)
        self.status.set(f"Đã lưu {path}")

    @staticmethod
    def _fill(tree: ttk.Treeview, rows) -> None:
        tree.delete(*tree.get_children())
        for row in rows:
            tree.insert("", "end", values=row)


_WORKFLOW_TEXT = """Quy trình trình bày (7 tab)

1. Kiểm tra
   - Chọn leaf / chain / trust anchor / policy / hostname.
   - Bấm "Chạy kiểm tra" → verdict PASS/FAIL/INDETERMINATE/ERROR và bảng finding.
   - Mỗi finding có rule_id, severity, evidence, remediation, source.

2. Chứng thư
   - Toàn bộ metadata parse được: subject, issuer, SAN, key type/size,
     signature hash, validity, BasicConstraints, EKU.

3. Chuỗi
   - Từng node từ leaf tới trust anchor: is_ca, trusted, fingerprint.
   - Lý do dừng chain được hiển thị dưới bảng.

4. CT log list
   - Chỉ metadata/provenance. Không phải CA share, không phải certificate share.
   - Không dùng để thực thi CT enforcement ngoài Chrome (Acceptable Use Policy).

5. Thực nghiệm
   - Đọc artifacts/summary.json: precision, recall, FPR, FNR, balanced accuracy,
     median runtime, CV runtime, coverage theo lớp lỗi, số finding B0/V1/V2.

6. Phân tích lỗi
   - Mọi sai khác verdict/rule class so với nhãn, kèm missing/extra class và root cause.
   - 10 FN của B0 là do parse-only không có rule; V1/V2 có 1 extra chain class
     trên leaf_is_ca.pem; V2 có 1 warning-only PROF-001.

7. Lưu ý khi bảo vệ
   - Precision/recall 1.00 là do 12 fixture khớp đúng nhãn đã tiêm,
     không phải bằng chứng tổng quát hóa trên WebPKI thật.
   - V1 và V2 bằng verdict vì rule strict duy nhất là cảnh báo MEDIUM;
     khác biệt hiện ra ở số finding, đúng giả thuyết H3.
"""


def _resolve(value: str | None) -> str | None:
    """Đường dẫn tương đối của preset được hiểu theo gốc project-demo."""
    if not value:
        return value
    path = pathlib.Path(value)
    return str(path if path.is_absolute() or path.exists() else ROOT / path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="certverifier.gui")
    parser.add_argument("--cert", help="đường dẫn leaf certificate")
    parser.add_argument("--chain", help="đường dẫn chain intermediates")
    parser.add_argument("--trust", help="đường dẫn trust anchors")
    parser.add_argument("--policy", help="đường dẫn policy YAML")
    parser.add_argument("--hostname", help="hostname cần kiểm tra")
    args = parser.parse_args(argv)

    root = tk.Tk()
    root.title("DT007 — Trình xác minh chứng thư số và chính sách thuật toán")
    root.geometry("1180x720")
    app = VerifierApp(root)
    for var, value in (
        (app.cert_var, _resolve(args.cert)), (app.chain_var, _resolve(args.chain)),
        (app.trust_var, _resolve(args.trust)), (app.policy_var, _resolve(args.policy)),
        (app.host_var, args.hostname),
    ):
        if value:
            var.set(value)
    if args.cert:
        app.run_evaluate()
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
