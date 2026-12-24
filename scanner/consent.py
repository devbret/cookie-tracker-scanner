from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

REJECT_PATTERNS = [
    r"\breject all\b", r"\breject\b", r"\bdecline\b", r"\bdeny\b", r"\brefuse\b",
    r"\bdo not accept\b", r"\bonly necessary\b", r"\bnecessary only\b", r"\bopt[- ]?out\b"
]
ACCEPT_PATTERNS = [
    r"\baccept all\b", r"\ballow all\b", r"\baccept\b", r"\bagree\b", r"\ballow\b",
    r"\bgot it\b", r"\bi understand\b", r"\bok\b"
]
ACCEPT_EXCLUDE_PATTERNS = REJECT_PATTERNS + [
    r"\bnecessary\b", r"\bessential\b", r"\brequired\b", r"\bselection\b",
    r"\bmanage\b", r"\bsettings\b", r"\bpreferences\b", r"\bcustomi[sz]e\b", r"\boptions\b"
]

def try_click_consent(page, mode: str, reject_selector: Optional[str], accept_selector: Optional[str]) -> Dict[str, Any]:
    result = {"attempted": True, "mode": mode, "clicked": False, "method": None, "error": None}
    try:
        if mode == "reject" and reject_selector:
            loc = page.locator(reject_selector)
            if loc.count() > 0:
                loc.first.click(timeout=3000)
                result.update({"clicked": True, "method": "selector", "selector": reject_selector})
                return result

        if mode == "accept" and accept_selector:
            loc = page.locator(accept_selector)
            if loc.count() > 0:
                loc.first.click(timeout=3000)
                result.update({"clicked": True, "method": "selector", "selector": accept_selector})
                return result

        patterns =[re.compile(p, re.I) for p in (REJECT_PATTERNS if mode == "reject" else ACCEPT_PATTERNS)]
        exclude = re.compile("|".join(ACCEPT_EXCLUDE_PATTERNS), re.I) if mode == "accept" else None

        for regex in patterns:
            btn = page.get_by_role("button", name=regex)
            if exclude:
                btn = btn.filter(has_not_text=exclude)
            if btn.count() > 0:
                btn.first.click(timeout=3000)
                result.update({"clicked": True, "method": "role_button_regex", "pattern": regex.pattern})
                return result

        candidates = page.locator("button, [role='button'], a, input[type='button'], input[type='submit']")
        n = candidates.count()
        texts: List[str] = []
        for i in range(min(n, 50)):
            try:
                texts.append((candidates.nth(i).inner_text(timeout=200) or "").strip())
            except Exception:
                texts.append("")

        for regex in patterns:
            for i, txt in enumerate(texts):
                if txt and regex.search(txt) and not (exclude and exclude.search(txt)):
                    candidates.nth(i).click(timeout=3000)
                    result.update({"clicked": True, "method": "text_scan", "pattern": regex.pattern, "label": txt})
                    return result

        result["method"] = "not_found"
        return result
    except Exception as e:
        result["error"] = repr(e)
        return result

def parse_actions(action_args: List[str]) -> List[Tuple[str, Optional[str]]]:
    actions: List[Tuple[str, Optional[str]]] = []
    for a in action_args:
        a = a.strip()
        if not a:
            continue
        if a == "scroll":
            actions.append(("scroll", None))
        elif a.startswith("idle:"):
            ms = a.split(":", 1)[1].strip()
            if not (ms.isascii() and ms.isdigit()):
                raise ValueError(f"Invalid idle duration (expected milliseconds): {a}")
            actions.append(("idle", ms))
        elif a.startswith("click:"):
            actions.append(("click", a.split(":", 1)[1]))
        else:
            raise ValueError(f"Unknown action: {a}")
    return actions

def perform_actions(page, actions: List[Tuple[str, Optional[str]]]) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    for kind, val in actions:
        if kind == "idle":
            ms = int(val or "0")
            page.wait_for_timeout(ms)
            results.append({"action": "idle", "ms": ms, "ok": True})
        elif kind == "click":
            sel = val or ""
            try:
                page.locator(sel).first.click(timeout=5000)
                results.append({"action": "click", "selector": sel, "ok": True})
            except Exception as e:
                results.append({"action": "click", "selector": sel, "ok": False, "error": repr(e)})
        elif kind == "scroll":
            try:
                page.evaluate(
                    """async () => {
                        const sleep = (ms) => new Promise(r => setTimeout(r, ms));
                        const total = Math.max(document.body.scrollHeight, document.documentElement.scrollHeight);
                        const step = Math.max(200, Math.floor(window.innerHeight * 0.6));
                        let y = 0;
                        while (y < total) {
                            window.scrollTo(0, y);
                            await sleep(200);
                            y += step;
                        }
                        window.scrollTo(0, 0);
                    }"""
                )
                results.append({"action": "scroll", "ok": True})
            except Exception as e:
                results.append({"action": "scroll", "ok": False, "error": repr(e)})
        else:
            results.append({"action": kind, "ok": False, "error": "unknown"})
    return results
