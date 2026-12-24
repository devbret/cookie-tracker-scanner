from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional

@dataclass
class ScanConfig:
    url: str
    out_dir: str
    headless: bool
    timeout_ms: int
    wait_until: str
    settle_ms: int
    max_events: int
    block_media: bool
    user_agent: Optional[str]
    viewport: str
    actions: List[str]
    consent: str
    reject_selector: Optional[str]
    accept_selector: Optional[str]
    report: bool

@dataclass
class _BrowserSession:
    browser: Any
    context: Any
    page: Any
    requests_log: List[Dict[str, Any]]
    responses_log: List[Dict[str, Any]]
    set_cookie_events: List[Dict[str, Any]]
    current_phase: Dict[str, str]

def viewport_settings(kind: str) -> Dict[str, Any]:
    if kind == "mobile":
        return {
            "viewport": {"width": 390, "height": 844},
            "is_mobile": True,
            "has_touch": True,
            "device_scale_factor": 2,
        }
    return {
        "viewport": {"width": 1365, "height": 900},
        "is_mobile": False,
        "has_touch": False,
        "device_scale_factor": 1,
    }
