from __future__ import annotations

import time
from dataclasses import asdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from playwright.sync_api import Request, Response, TimeoutError as PWTimeoutError

from .config import ScanConfig, _BrowserSession, viewport_settings
from .consent import parse_actions, perform_actions, try_click_consent
from .cookies import diff_cookies, enrich_cookies, top_counts
from .reports import write_report_html, write_report_md
from .urls import classify_party, host_of, registrable
from .utils import console, json_dump, now_ts, sha256_text

def _setup_browser(pw, cfg: ScanConfig, out_path: Path, site_etld1: str) -> _BrowserSession:
    requests_log: List[Dict[str, Any]] = []
    responses_log: List[Dict[str, Any]] = []
    set_cookie_events: List[Dict[str, Any]] = []
    current_phase = {"name": "baseline"}
    event_count = {"n": 0}

    browser = pw.chromium.launch(headless=cfg.headless)

    ctx_kwargs: Dict[str, Any] = {}
    if cfg.user_agent:
        ctx_kwargs["user_agent"] = cfg.user_agent
    ctx_kwargs.update(viewport_settings(cfg.viewport))

    har_path = out_path / "scan.har"
    context = browser.new_context(record_har_path=str(har_path), record_har_content="omit", **ctx_kwargs)

    if cfg.block_media:
        def route_handler(route, request):
            if request.resource_type in ("image", "media", "font"):
                return route.abort()
            return route.continue_()
        context.route("**/*", route_handler)

    page = context.new_page()
    context.tracing.start(screenshots=True, snapshots=True, sources=False)

    def log_request(req: Request) -> None:
        try:
            if event_count["n"] >= cfg.max_events:
                return
            event_count["n"] += 1

            try:
                frame_url = req.frame.url if req.frame else None
            except Exception:
                frame_url = None

            redirect_chain = []
            try:
                r = req
                while True:
                    prev = r.redirected_from
                    if not prev:
                        break
                    redirect_chain.append(prev.url)
                    r = prev
                redirect_chain = list(reversed(redirect_chain))
            except Exception:
                redirect_chain = []

            referer = None
            try:
                for k, v in req.headers.items():
                    if k.lower() == "referer":
                        referer = v
                        break
            except Exception:
                pass

            h = host_of(req.url)
            host_, r_etld1, party = classify_party(site_etld1, h)

            requests_log.append({
                "phase": current_phase["name"],
                "ts_ms": int(time.time() * 1000),
                "url": req.url,
                "host": host_,
                "etld1": r_etld1,
                "party": party,
                "method": req.method,
                "resource_type": req.resource_type,
                "is_navigation_request": req.is_navigation_request(),
                "frame_url": frame_url,
                "referer": referer,
                "headers": req.headers,
                "post_data_bytes": len(req.post_data_buffer or b""),
                "redirect_chain": redirect_chain,
            })
        except Exception as ex:
            requests_log.append({
                "phase": current_phase["name"],
                "ts_ms": int(time.time() * 1000),
                "url": getattr(req, "url", None),
                "error": f"log_request_failed: {repr(ex)}",
            })

    def log_response(res: Response) -> None:
        try:
            if event_count["n"] >= cfg.max_events:
                return
            event_count["n"] += 1

            req = res.request
            headers = res.headers

            try:
                set_cookies = res.header_values("set-cookie")
            except Exception:
                set_cookies = []
            for set_cookie in set_cookies:
                set_cookie_events.append({
                    "phase": current_phase["name"],
                    "ts_ms": int(time.time() * 1000),
                    "response_url": res.url,
                    "request_url": req.url,
                    "set_cookie": set_cookie,
                })

            try:
                frame_url = req.frame.url if req.frame else None
            except Exception:
                frame_url = None

            content_type = headers.get("content-type") or headers.get("Content-Type")

            h = host_of(res.url)
            host_, r_etld1, party = classify_party(site_etld1, h)

            responses_log.append({
                "phase": current_phase["name"],
                "ts_ms": int(time.time() * 1000),
                "url": res.url,
                "host": host_,
                "etld1": r_etld1,
                "party": party,
                "status": res.status,
                "status_text": res.status_text,
                "request_url": req.url,
                "method": req.method,
                "resource_type": req.resource_type,
                "frame_url": frame_url,
                "headers": headers,
                "content_type": content_type,
            })
        except Exception as ex:
            responses_log.append({
                "phase": current_phase["name"],
                "ts_ms": int(time.time() * 1000),
                "url": getattr(res, "url", None),
                "error": f"log_response_failed: {repr(ex)}",
            })

    page.on("request", log_request)
    page.on("response", log_response)

    return _BrowserSession(
        browser=browser,
        context=context,
        page=page,
        requests_log=requests_log,
        responses_log=responses_log,
        set_cookie_events=set_cookie_events,
        current_phase=current_phase,
    )

def _close_session(session: _BrowserSession, trace_path: Path) -> None:
    steps = [
        ("tracing.stop", lambda: session.context.tracing.stop(path=str(trace_path))),
        ("context.close", session.context.close),
        ("browser.close", session.browser.close),
    ]
    for name, step in steps:
        try:
            step()
        except Exception as ex:
            console.print(f"[yellow]Cleanup step {name} failed:[/yellow] {ex!r}")

def _navigate(page, cfg: ScanConfig) -> Tuple[bool, Optional[str], str]:
    try:
        page.goto(cfg.url, wait_until=cfg.wait_until, timeout=cfg.timeout_ms)
        return True, None, page.url
    except PWTimeoutError as ex:
        return False, f"Timeout: {ex}", page.url
    except Exception as ex:
        return False, f"Error: {ex}", page.url

def _collect_scripts(page, site_etld1: str) -> List[Dict[str, Any]]:
    try:
        scripts = page.evaluate(
            """() => Array.from(document.scripts).map(s => ({
                src: s.src || null,
                inline: !s.src,
                type: s.type || null,
                async: !!s.async,
                defer: !!s.defer,
                nomodule: !!s.noModule,
                textLen: s.text ? s.text.length : 0,
                textSample: (s.text && s.text.length) ? s.text.slice(0, 200) : null
            }))"""
        )
    except Exception:
        return []

    for s in scripts:
        if s.get("inline") and s.get("textSample") is not None:
            s["inline_sha256_sample"] = sha256_text(s.get("textSample") or "")
        if s.get("src"):
            h = host_of(s["src"])
            host_, r_etld1, party = classify_party(site_etld1, h)
            s["host"] = host_
            s["etld1"] = r_etld1
            s["party"] = party
        else:
            s["host"] = None
            s["etld1"] = None
            s["party"] = "first"
    return scripts

def _collect_iframes(page, site_etld1: str) -> List[Dict[str, Any]]:
    try:
        iframes = page.evaluate(
            """() => Array.from(document.querySelectorAll("iframe")).map(f => ({
                src: f.src || null,
                id: f.id || null,
                name: f.name || null,
                title: f.title || null
            }))"""
        )
    except Exception:
        return []

    for fr in iframes:
        if fr.get("src"):
            h = host_of(fr["src"])
            host_, r_etld1, party = classify_party(site_etld1, h)
            fr["host"] = host_
            fr["etld1"] = r_etld1
            fr["party"] = party
        else:
            fr["host"] = None
            fr["etld1"] = None
            fr["party"] = "first"
    return iframes

def _post_nav_collect(
    page,
    context,
    cfg: ScanConfig,
    current_phase: Dict[str, str],
    site_etld1: str,
    screenshot_path: Path,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, Any], List[Dict[str, Any]]]:
    consent_result: Dict[str, Any] = {"attempted": False}
    if cfg.consent in ("try", "reject", "accept"):
        mode = "accept" if cfg.consent == "accept" else "reject"
        if cfg.consent == "try":
            r1 = try_click_consent(page, "reject", cfg.reject_selector, cfg.accept_selector)
            if not r1.get("clicked"):
                r2 = try_click_consent(page, "accept", cfg.reject_selector, cfg.accept_selector)
                consent_result = {"attempted": True, "sequence": [r1, r2]}
            else:
                consent_result = {"attempted": True, "sequence": [r1]}
        else:
            consent_result = try_click_consent(page, mode, cfg.reject_selector, cfg.accept_selector)
        page.wait_for_timeout(800)

    if cfg.settle_ms > 0:
        try:
            page.wait_for_timeout(cfg.settle_ms)
        except Exception:
            pass

    cookies_after_settle = context.cookies()

    try:
        page.screenshot(path=str(screenshot_path), full_page=True)
    except Exception:
        pass

    scripts = _collect_scripts(page, site_etld1)
    iframes = _collect_iframes(page, site_etld1)

    action_results: List[Dict[str, Any]] = []
    cookies_after_actions = cookies_after_settle
    actions = parse_actions(cfg.actions or [])
    if actions:
        current_phase["name"] = "interaction"
        action_results = perform_actions(page, actions)
        page.wait_for_timeout(800)
        cookies_after_actions = context.cookies()
        try:
            page.screenshot(path=str(screenshot_path), full_page=True)
        except Exception:
            pass

    return cookies_after_settle, cookies_after_actions, scripts, iframes, consent_result, action_results

def _write_scan_artifacts(
    out_path: Path,
    summary: Dict[str, Any],
    requests_log: List[Dict[str, Any]],
    responses_log: List[Dict[str, Any]],
    set_cookie_events: List[Dict[str, Any]],
    cookies_before_e: List[Dict[str, Any]],
    cookies_after_nav_e: List[Dict[str, Any]],
    cookies_after_settle_e: List[Dict[str, Any]],
    cookies_after_actions_e: List[Dict[str, Any]],
    cookie_deltas: Dict[str, Any],
    scripts: List[Dict[str, Any]],
    iframes: List[Dict[str, Any]],
    domains: Dict[str, Any],
    cfg: ScanConfig,
) -> None:
    json_dump(out_path / "summary.json", summary)
    json_dump(out_path / "requests.json", requests_log)
    json_dump(out_path / "responses.json", responses_log)
    json_dump(out_path / "set_cookie_events.json", set_cookie_events)
    json_dump(out_path / "cookies_before.json", cookies_before_e)
    json_dump(out_path / "cookies_after_nav.json", cookies_after_nav_e)
    json_dump(out_path / "cookies_after_settle.json", cookies_after_settle_e)
    json_dump(out_path / "cookies_after_actions.json", cookies_after_actions_e)
    json_dump(out_path / "cookie_deltas.json", cookie_deltas)
    json_dump(out_path / "scripts.json", scripts)
    json_dump(out_path / "iframes.json", iframes)
    json_dump(out_path / "domains.json", domains)

    if cfg.report:
        report_delta = cookie_deltas.get("before_to_after_actions", {})
        write_report_md(out_path, summary, domains, report_delta)
        write_report_html(out_path, summary, domains, report_delta)

def run_single_scan(
    pw,
    cfg: ScanConfig,
    out_path: Path,
    scenario_name: str,
) -> Dict[str, Any]:
    scan_start = time.time()

    scanned_host = host_of(cfg.url)
    site_etld1 = registrable(scanned_host)
    screenshot_path = out_path / "screenshot.png"

    session = _setup_browser(pw, cfg, out_path, site_etld1)

    try:
        cookies_before = session.context.cookies()
        nav_ok, nav_error, final_url = _navigate(session.page, cfg)
        cookies_after_nav = session.context.cookies()

        cookies_after_settle, cookies_after_actions, scripts, iframes, consent_result, action_results = (
            _post_nav_collect(
                session.page, session.context, cfg, session.current_phase,
                site_etld1, screenshot_path,
            )
        )
    finally:
        _close_session(session, out_path / "trace.zip")

    duration_ms = int((time.time() - scan_start) * 1000)

    cookies_before_e = enrich_cookies(cookies_before, site_etld1)
    cookies_after_nav_e = enrich_cookies(cookies_after_nav, site_etld1)
    cookies_after_settle_e = enrich_cookies(cookies_after_settle, site_etld1)
    cookies_after_actions_e = enrich_cookies(cookies_after_actions, site_etld1)

    cookie_deltas = {
        "before_to_after_nav": diff_cookies(cookies_before_e, cookies_after_nav_e),
        "after_nav_to_after_settle": diff_cookies(cookies_after_nav_e, cookies_after_settle_e),
        "after_settle_to_after_actions": diff_cookies(cookies_after_settle_e, cookies_after_actions_e),
        "before_to_after_actions": diff_cookies(cookies_before_e, cookies_after_actions_e),
    }

    request_etld1s = [r.get("etld1") for r in session.requests_log if r.get("etld1")]
    tp_etld1s = [r.get("etld1") for r in session.requests_log if r.get("party") == "third" and r.get("etld1")]

    top_tp = top_counts(tp_etld1s, limit=25)
    top_all = top_counts([x for x in request_etld1s if x], limit=25)

    domains_data = {
        "site": {"host": scanned_host, "etld1": site_etld1},
        "all": {
            "unique_etld1": sorted(set(x for x in request_etld1s if x)),
            "top_by_requests": top_all,
        },
        "third_party": {
            "unique_etld1": sorted(set(x for x in tp_etld1s if x)),
            "top_by_requests": top_tp,
        }
    }

    summary = {
        "scanned_url": cfg.url,
        "final_url": final_url,
        "nav_ok": nav_ok,
        "nav_error": nav_error,
        "timestamp": now_ts(),
        "duration_ms": duration_ms,
        "scenario": scenario_name,
        "viewport": cfg.viewport,
        "requests_total": len(session.requests_log),
        "responses_total": len(session.responses_log),
        "cookies_before_total": len(cookies_before_e),
        "cookies_after_actions_total": len(cookies_after_actions_e),
        "script_tags_total": len(scripts),
        "iframe_tags_total": len(iframes),
        "third_party_request_domains": len(domains_data["third_party"]["unique_etld1"]),
        "consent_result": consent_result,
        "actions": action_results,
        "artifacts": {
            "requests": "requests.json",
            "responses": "responses.json",
            "cookies_before": "cookies_before.json",
            "cookies_after_nav": "cookies_after_nav.json",
            "cookies_after_settle": "cookies_after_settle.json",
            "cookies_after_actions": "cookies_after_actions.json",
            "cookie_deltas": "cookie_deltas.json",
            "scripts": "scripts.json",
            "iframes": "iframes.json",
            "domains": "domains.json",
            "set_cookie_events": "set_cookie_events.json",
            "summary": "summary.json",
            "screenshot": "screenshot.png",
            "trace": "trace.zip",
            "har": "scan.har",
            "report_md": "report.md",
            "report_html": "report.html",
        },
        "config": asdict(cfg),
    }

    _write_scan_artifacts(
        out_path, summary,
        session.requests_log, session.responses_log, session.set_cookie_events,
        cookies_before_e, cookies_after_nav_e, cookies_after_settle_e, cookies_after_actions_e,
        cookie_deltas, scripts, iframes, domains_data, cfg,
    )

    return summary
