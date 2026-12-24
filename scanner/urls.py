from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Tuple
from urllib.parse import urlparse

import tldextract

from .utils import now_ts

def ensure_scheme(url: str) -> str:
    p = urlparse(url)
    if not p.scheme:
        return "https://" + url
    return url

def host_of(url: str) -> str:
    try:
        return urlparse(url).hostname or ""
    except Exception:
        return ""

def safe_slug(s: str) -> str:
    s = s.strip().lower()
    s = re.sub(r"[^a-z0-9\-_.]+", "-", s)
    s = re.sub(r"-{2,}", "-", s).strip("-")
    return s or "site"

def etld1(host: str) -> str:
    ext = tldextract.extract(host, include_psl_private_domains=True)
    if not ext.suffix or not ext.domain:
        return host
    return f"{ext.domain}.{ext.suffix}"

def registrable(host: str) -> str:
    return etld1(host) if host else ""

def is_local_or_private_host(host: str) -> bool:
    if not host:
        return True
    h = host.lower()
    if h == "localhost":
        return True
    if h.endswith(".local"):
        return True
    try:
        return ipaddress.ip_address(h).is_private
    except ValueError:
        return False

def build_out_path(base_dir: str, url: str) -> Path:
    p = urlparse(url)
    host = p.hostname or "site"
    site = safe_slug(etld1(host))
    ts = now_ts()
    out = Path(base_dir) / site / str(ts)
    out.mkdir(parents=True, exist_ok=True)
    return out

def classify_party(site_etld1: str, resource_host: str) -> Tuple[str, str, str]:
    h = (resource_host or "").lstrip(".")
    r = registrable(h)
    party = "third"
    if site_etld1 and r and r == site_etld1:
        party = "first"
    return h, r, party
