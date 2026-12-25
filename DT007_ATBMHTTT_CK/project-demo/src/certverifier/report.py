"""Deterministic JSON và static HTML report, luôn escape dữ liệu."""
from __future__ import annotations

import html
import json
from pathlib import Path

from .models import Report


def report_json(report: Report) -> str:
    return json.dumps(report.to_dict(), ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def write_json(report: Report, path: str | Path) -> None:
    Path(path).write_text(report_json(report), encoding="utf-8")


def report_html(report: Report) -> str:
    d = report.to_dict()
    findings = "".join(
        "<tr>" + "".join(
            f"<td>{html.escape(str(f.get(k, '')))}</td>"
            for k in ("rule_id", "severity", "message", "evidence", "remediation", "source")
        ) + "</tr>"
        for f in d["findings"]
    )
    cert = html.escape(json.dumps(d["certificate"], ensure_ascii=False, indent=2))
    return f"""<!doctype html>
<meta charset="utf-8"><title>Certificate verifier report</title>
<style>body{{font:15px system-ui;max-width:1100px;margin:2rem auto}} .verdict{{font-size:2rem;font-weight:bold}} pre{{background:#f4f4f4;padding:1rem;overflow:auto}} table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #ccc;padding:.4rem;text-align:left;vertical-align:top}}</style>
<h1>Certificate verifier report</h1>
<p class="verdict">Verdict: {html.escape(d['verdict'])}</p>
<p>Policy: {html.escape(d['policy_name'])} · Hostname: {html.escape(str(d['hostname'] or '—'))} · Runtime: {d['runtime_ms']} ms</p>
<h2>Certificate</h2><pre>{cert}</pre>
<h2>Findings</h2><table><thead><tr><th>Rule</th><th>Severity</th><th>Message</th><th>Evidence</th><th>Remediation</th><th>Source</th></tr></thead><tbody>{findings}</tbody></table>
"""


def write_html(report: Report, path: str | Path) -> None:
    Path(path).write_text(report_html(report), encoding="utf-8")
