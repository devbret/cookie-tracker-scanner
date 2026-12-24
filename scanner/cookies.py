from __future__ import annotations

from collections import Counter
from typing import Any, Dict, List, Tuple

from .urls import classify_party

def cookie_key(c: Dict[str, Any]) -> str:
    return f'{c.get("name")}::{c.get("domain")}::{c.get("path")}'

def diff_cookies(before: List[Dict[str, Any]], after: List[Dict[str, Any]]) -> Dict[str, Any]:
    b = {cookie_key(c): c for c in before}
    a = {cookie_key(c): c for c in after}
    added = [a[k] for k in a.keys() - b.keys()]
    removed = [b[k] for k in b.keys() - a.keys()]
    changed = []

    for k in a.keys() & b.keys():
        fields = ["expires", "secure", "httpOnly", "sameSite", "value"]
        diffs = {}
        for f in fields:
            if a[k].get(f) != b[k].get(f):
                diffs[f] = {"before": b[k].get(f), "after": a[k].get(f)}
        if diffs:
            changed.append({"key": k, "diffs": diffs})

    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "counts": {"before": len(before), "after": len(after), "added": len(added), "removed": len(removed), "changed": len(changed)}
    }

def top_counts(items: List[str], limit: int = 15) -> List[Tuple[str, int]]:
    return Counter(items).most_common(limit)

def enrich_cookies(cookies: List[Dict[str, Any]], site_etld1: str) -> List[Dict[str, Any]]:
    enriched = []
    for c in cookies:
        dom = (c.get("domain") or "").lstrip(".")
        host_, r_etld1, party = classify_party(site_etld1, dom)
        cc = dict(c)
        cc["domain_host"] = host_
        cc["domain_etld1"] = r_etld1
        cc["party"] = party
        enriched.append(cc)
    return enriched
