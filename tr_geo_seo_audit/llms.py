"""Analyzer for /llms.txt and /llms-full.txt AI discovery manifests."""

from __future__ import annotations

import re
from typing import Any, Dict, Optional

from .ssrf import FetcherFn


def looks_like_html(content_type: Optional[str], text: str) -> bool:
    if content_type and ("text/html" in content_type.lower() or "xhtml" in content_type.lower()):
        return True
    head = text[:512].lstrip().lower()
    return head.startswith("<!doctype html") or head.startswith("<html")


def inspect_llms_text(
    url: str,
    status: int,
    content_type: Optional[str],
    body: bytes,
) -> Dict[str, Any]:
    text = body.decode("utf-8", errors="replace")
    is_html = looks_like_html(content_type, text)
    ok = status == 200 and len(body) > 0 and not is_html

    if not ok:
        return {
            "url": url,
            "ok": False,
            "status": status,
            "content_type": content_type,
            "bytes": len(body),
            "lines": 0,
            "has_h1": False,
            "has_summary": False,
            "link_count": 0,
            "is_html_fallback": is_html,
        }

    md_links = re.findall(r"\[[^\]]+\]\(https?://[^)\s]+\)", text)
    raw_urls = set(re.findall(r"https?://[^\s)>\"']+", text))
    return {
        "url": url,
        "ok": True,
        "status": status,
        "content_type": content_type,
        "bytes": len(body),
        "lines": len(text.strip().splitlines()),
        "has_h1": bool(re.search(r"^#\s+\S+", text, re.MULTILINE)),
        "has_summary": bool(re.search(r"^>\s+\S+", text, re.MULTILINE)),
        "link_count": max(len(md_links), len(raw_urls)),
        "is_html_fallback": False,
    }


def audit_llms_file(url: str, fetcher: FetcherFn) -> Dict[str, Any]:
    try:
        resp = fetcher(url)
    except Exception as exc:
        return {
            "url": url,
            "ok": False,
            "status": None,
            "content_type": None,
            "bytes": 0,
            "lines": 0,
            "has_h1": False,
            "has_summary": False,
            "link_count": 0,
            "is_html_fallback": False,
            "error": str(exc),
        }

    return inspect_llms_text(
        resp.url,
        resp.status,
        resp.headers.get("content-type"),
        resp.body,
    )
