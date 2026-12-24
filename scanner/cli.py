from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from pathlib import Path
from typing import Any, Dict, List, Tuple

from playwright.sync_api import sync_playwright

from .config import ScanConfig
from .consent import parse_actions
from .cookies import cookie_key
from .reports import summarize_console
from .scan import run_single_scan
from .urls import build_out_path, ensure_scheme, host_of, is_local_or_private_host
from .utils import console, json_dump

def make_scenario_out(out_root: Path, scenario: str, viewport: str) -> Path:
    p = out_root / f"{scenario}_{viewport}"
    p.mkdir(parents=True, exist_ok=True)
    return p

def extract_domain_sets(summary_dir: Path) -> Tuple[set, set]:
    domains = json.loads((summary_dir / "domains.json").read_text(encoding="utf-8"))
    tp = set(domains.get("third_party", {}).get("unique_etld1", []) or [])

    cookies = json.loads((summary_dir / "cookies_after_actions.json").read_text(encoding="utf-8"))
    ck = set(cookie_key(c) for c in cookies)
    return tp, ck

def main():
    ap = argparse.ArgumentParser(description="Comprehensive Playwright tracking surface scanner.")
    ap.add_argument("url", help="URL to scan (https://example.com or example.com)")
    ap.add_argument("--out", default="scans", help="Output directory (default: scans)")
    ap.add_argument("--headed", action="store_true", help="Run headed (not headless)")
    ap.add_argument("--timeout", type=int, default=45000, help="Navigation timeout ms (default: 45000)")
    ap.add_argument("--wait-until", default="networkidle", choices=["load", "domcontentloaded", "networkidle"],
                    help="Playwright wait_until (default: networkidle)")
    ap.add_argument("--settle-ms", type=int, default=2000, help="Extra settle time after navigation (default: 2000)")
    ap.add_argument("--max-events", type=int, default=4000, help="Stop logging after N events (default: 4000)")
    ap.add_argument("--block-media", action="store_true", help="Block images/video/fonts to reduce noise")
    ap.add_argument("--ua", default=None, help="Custom User-Agent string")

    ap.add_argument("--viewport", default="desktop", choices=["desktop", "mobile", "both"],
                    help="Viewport mode (default: desktop)")

    ap.add_argument("--action", action="append", default=[],
                    help="Interaction action(s): scroll | idle:<ms> | click:<css>. Can be repeated.")

    ap.add_argument("--consent", default="none", choices=["none", "try", "reject", "accept", "compare"],
                    help="Consent mode. 'compare' runs baseline/reject/accept (default: none).")
    ap.add_argument("--reject-selector", default=None, help="CSS selector to click Reject (overrides heuristics)")
    ap.add_argument("--accept-selector", default=None, help="CSS selector to click Accept (overrides heuristics)")

    ap.add_argument("--no-report", action="store_true", help="Disable report.md/report.html generation")

    args = ap.parse_args()

    try:
        parse_actions(args.action or [])
    except ValueError as exc:
        ap.error(str(exc))

    url = ensure_scheme(args.url)
    host = host_of(url)
    if is_local_or_private_host(host):
        raise SystemExit(f"Refusing to scan local/private host: {host}")

    out_root = build_out_path(args.out, url)
    console.print(f"[bold]Output root:[/bold] {out_root}")

    viewports = ["desktop", "mobile"] if args.viewport == "both" else [args.viewport]

    base_cfg = {
        "url": url,
        "out_dir": str(out_root),
        "headless": not args.headed,
        "timeout_ms": args.timeout,
        "wait_until": args.wait_until,
        "settle_ms": args.settle_ms,
        "max_events": args.max_events,
        "block_media": args.block_media,
        "user_agent": args.ua,
        "actions": args.action or [],
        "reject_selector": args.reject_selector,
        "accept_selector": args.accept_selector,
        "report": not args.no_report,
    }

    if args.consent == "compare":
        scenarios = [
            ("baseline", "none"),
            ("reject", "reject"),
            ("accept", "accept"),
        ]
    else:
        scenarios = [("single", args.consent)]

    all_run_summaries: List[Dict[str, Any]] = []
    consent_compare_output: Dict[str, Any] = {}
    failed_runs = 0

    with sync_playwright() as pw:
        for viewport in viewports:
            scenario_dirs: Dict[str, Path] = {}

            for scenario_name, consent_mode in scenarios:
                scenario_out = make_scenario_out(out_root, scenario_name, viewport)
                scenario_dirs[scenario_name] = scenario_out

                cfg = ScanConfig(
                    **base_cfg,
                    viewport=viewport,
                    consent=consent_mode,
                )
                try:
                    summary = run_single_scan(pw, cfg, scenario_out, scenario_name)
                    summarize_console(summary)
                except Exception as ex:
                    console.print(f"[red]Scan failed ({scenario_name}, {viewport}):[/red] {ex!r}")
                    summary = {
                        "scanned_url": url,
                        "scenario": scenario_name,
                        "viewport": viewport,
                        "error": repr(ex),
                        "config": asdict(cfg),
                    }
                    json_dump(scenario_out / "summary.json", summary)
                    failed_runs += 1
                all_run_summaries.append(summary)

            if args.consent == "compare":
                try:
                    tp_base, ck_base = extract_domain_sets(scenario_dirs["baseline"])
                    tp_rej, ck_rej = extract_domain_sets(scenario_dirs["reject"])
                    tp_acc, ck_acc = extract_domain_sets(scenario_dirs["accept"])

                    consent_compare_output[viewport] = {
                        "third_party_domains": {
                            "baseline": sorted(tp_base),
                            "reject": sorted(tp_rej),
                            "accept": sorted(tp_acc),
                            "reject_minus_baseline": sorted(tp_rej - tp_base),
                            "baseline_minus_reject": sorted(tp_base - tp_rej),
                            "accept_minus_reject": sorted(tp_acc - tp_rej),
                        },
                        "cookies": {
                            "baseline": sorted(ck_base),
                            "reject": sorted(ck_rej),
                            "accept": sorted(ck_acc),
                            "reject_minus_baseline": sorted(ck_rej - ck_base),
                            "baseline_minus_reject": sorted(ck_base - ck_rej),
                            "accept_minus_reject": sorted(ck_acc - ck_rej),
                        }
                    }
                except Exception as ex:
                    consent_compare_output[viewport] = {"error": repr(ex)}

    json_dump(out_root / "runs_summary.json", {"runs": all_run_summaries})

    if args.consent == "compare":
        json_dump(out_root / "consent_comparison.json", consent_compare_output)
        console.print(f"[green]Wrote[/green] {out_root / 'consent_comparison.json'}")

    if failed_runs:
        raise SystemExit(f"Done, but {failed_runs} scan(s) failed; see summary.json in each failed scenario folder.")
    console.print("[green]Done.[/green]")
