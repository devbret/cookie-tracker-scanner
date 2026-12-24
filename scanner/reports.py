from __future__ import annotations

import html
from pathlib import Path
from typing import Any, Dict, List

from rich.table import Table

from .utils import console

def summarize_console(summary: Dict[str, Any]) -> None:
    table = Table(title="Scan Summary")
    table.add_column("Metric")
    table.add_column("Value", justify="right")
    for k in [
        "scanned_url",
        "scenario",
        "viewport",
        "final_url",
        "duration_ms",
        "requests_total",
        "responses_total",
        "cookies_before_total",
        "cookies_after_actions_total",
        "script_tags_total",
        "iframe_tags_total",
        "third_party_request_domains",
    ]:
        if k in summary:
            table.add_row(k, str(summary[k]))
    console.print(table)

def write_report_md(out_path: Path, summary: Dict[str, Any], domains: Dict[str, Any], cookies_delta: Dict[str, Any]) -> None:
    lines: List[str] = []
    lines.append(f"# Tracking Surface Report\n")
    lines.append(f"- **URL:** {summary.get('scanned_url')}")
    lines.append(f"- **Scenario:** {summary.get('scenario')}")
    lines.append(f"- **Viewport:** {summary.get('viewport')}")
    lines.append(f"- **Timestamp:** {summary.get('timestamp')}")
    lines.append(f"- **Final URL:** {summary.get('final_url')}\n")

    lines.append("## Totals\n")
    lines.append(f"- Requests: **{summary.get('requests_total')}**")
    lines.append(f"- Responses: **{summary.get('responses_total')}**")
    lines.append(f"- Script tags: **{summary.get('script_tags_total')}**")
    lines.append(f"- Iframe tags: **{summary.get('iframe_tags_total')}**")
    lines.append(f"- Cookies (before): **{summary.get('cookies_before_total')}**")
    lines.append(f"- Cookies (after actions): **{summary.get('cookies_after_actions_total')}**\n")

    lines.append("## Cookie Changes\n")
    counts = cookies_delta.get("counts", {})
    lines.append(f"- Added: **{counts.get('added', 0)}**")
    lines.append(f"- Removed: **{counts.get('removed', 0)}**")
    lines.append(f"- Changed: **{counts.get('changed', 0)}**\n")

    tp = domains.get("third_party", {})
    top_tp = tp.get("top_by_requests", [])
    lines.append("## Top Third-Party Domains (by request count)\n")
    if top_tp:
        for d, c in top_tp[:15]:
            lines.append(f"- {d}: {c}")
    else:
        lines.append("- (none detected)")

    lines.append("\n## Artifacts\n")
    art = summary.get("artifacts", {})
    for k, v in art.items():
        lines.append(f"- {k}: `{v}`")

    (out_path / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

def write_report_html(out_path: Path, summary: Dict[str, Any], domains: Dict[str, Any], cookies_delta: Dict[str, Any]) -> None:
    tp = domains.get("third_party", {}).get("top_by_requests", [])
    cookie_counts = cookies_delta.get("counts", {})

    def e(v: Any) -> str:
        return html.escape(str(v)) if v is not None else ""

    rows = "".join(
        f"<tr><td>{e(d)}</td><td style='text-align:right'>{e(c)}</td></tr>"
        for d, c in tp[:20]
    ) or "<tr><td colspan='2'>(none detected)</td></tr>"

    artifact_items = "".join(
        f"<li>{e(k)}: <code>{e(v)}</code></li>"
        for k, v in (summary.get("artifacts") or {}).items()
    )

    html_out = f"""<!doctype html>
                <html>
                <head>
                <meta charset="utf-8"/>
                <title>Tracking Surface Report</title>
                <style>
                    body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; margin: 24px; }}
                    .card {{ border: 1px solid #ddd; border-radius: 12px; padding: 16px; margin-bottom: 16px; }}
                    table {{ border-collapse: collapse; width: 100%; }}
                    td, th {{ border-bottom: 1px solid #eee; padding: 8px; }}
                    th {{ text-align: left; }}
                    code {{ background: #f6f6f6; padding: 2px 6px; border-radius: 6px; }}
                </style>
                </head>
                <body>
                <h1>Tracking Surface Report</h1>

                <div class="card">
                    <div><b>URL:</b> {e(summary.get('scanned_url'))}</div>
                    <div><b>Scenario:</b> {e(summary.get('scenario'))}</div>
                    <div><b>Viewport:</b> {e(summary.get('viewport'))}</div>
                    <div><b>Timestamp:</b> {e(summary.get('timestamp'))}</div>
                    <div><b>Final URL:</b> {e(summary.get('final_url'))}</div>
                </div>

                <div class="card">
                    <h2>Totals</h2>
                    <ul>
                    <li>Requests: <b>{e(summary.get('requests_total'))}</b></li>
                    <li>Responses: <b>{e(summary.get('responses_total'))}</b></li>
                    <li>Script tags: <b>{e(summary.get('script_tags_total'))}</b></li>
                    <li>Iframe tags: <b>{e(summary.get('iframe_tags_total'))}</b></li>
                    <li>Cookies (before): <b>{e(summary.get('cookies_before_total'))}</b></li>
                    <li>Cookies (after actions): <b>{e(summary.get('cookies_after_actions_total'))}</b></li>
                    </ul>
                </div>

                <div class="card">
                    <h2>Cookie Changes</h2>
                    <ul>
                    <li>Added: <b>{e(cookie_counts.get('added', 0))}</b></li>
                    <li>Removed: <b>{e(cookie_counts.get('removed', 0))}</b></li>
                    <li>Changed: <b>{e(cookie_counts.get('changed', 0))}</b></li>
                    </ul>
                </div>

                <div class="card">
                    <h2>Top Third-Party Domains (by request count)</h2>
                    <table>
                    <thead><tr><th>Domain</th><th style="text-align:right">Requests</th></tr></thead>
                    <tbody>{rows}</tbody>
                    </table>
                </div>

                <div class="card">
                    <h2>Artifacts</h2>
                    <ul>{artifact_items}</ul>
                </div>

                <div class="card">
                    <h2>Screenshot</h2>
                    <div><img src="screenshot.png" style="max-width:100%; border:1px solid #eee; border-radius:12px;"></div>
                </div>
                </body>
                </html>
                """
    (out_path / "report.html").write_text(html_out, encoding="utf-8")
