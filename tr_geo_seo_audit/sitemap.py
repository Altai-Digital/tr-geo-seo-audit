"""XML sitemap analyzer supporting urlset and sitemapindex."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple

from .ssrf import FetcherFn

MAX_CHILD_SITEMAPS = 10


def _strip_ns(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def parse_sitemap_xml(xml_bytes: bytes) -> Tuple[str, List[Tuple[str, Optional[str]]]]:
    if b"<!DOCTYPE" in xml_bytes[:1024].upper() or b"<!ENTITY" in xml_bytes[:1024].upper():
        raise ValueError("Refused XML containing DOCTYPE or ENTITY declarations.")

    root = ET.fromstring(xml_bytes)
    root_name = _strip_ns(root.tag)
    entries: List[Tuple[str, Optional[str]]] = []

    if root_name == "sitemapindex":
        for child in root:
            if _strip_ns(child.tag) != "sitemap":
                continue
            loc: Optional[str] = None
            lastmod: Optional[str] = None
            for elem in child:
                name = _strip_ns(elem.tag)
                if name == "loc" and elem.text:
                    loc = elem.text.strip()
                elif name == "lastmod" and elem.text:
                    lastmod = elem.text.strip()
            if loc:
                entries.append((loc, lastmod))
    elif root_name == "urlset":
        for child in root:
            if _strip_ns(child.tag) != "url":
                continue
            loc = None
            lastmod = None
            for elem in child:
                name = _strip_ns(elem.tag)
                if name == "loc" and elem.text:
                    loc = elem.text.strip()
                elif name == "lastmod" and elem.text:
                    lastmod = elem.text.strip()
            if loc:
                entries.append((loc, lastmod))

    return root_name, entries


def audit_sitemap(sitemap_url: str, fetcher: FetcherFn) -> Dict[str, Any]:
    try:
        resp = fetcher(sitemap_url)
    except Exception as exc:
        return {
            "url": sitemap_url,
            "ok": False,
            "status": None,
            "root_type": None,
            "url_count": 0,
            "child_sitemaps": 0,
            "lastmod_distribution": {},
            "sample_urls": [],
            "error": str(exc),
        }

    if resp.status != 200:
        return {
            "url": resp.url,
            "ok": False,
            "status": resp.status,
            "root_type": None,
            "url_count": 0,
            "child_sitemaps": 0,
            "lastmod_distribution": {},
            "sample_urls": [],
        }

    try:
        root_type, entries = parse_sitemap_xml(resp.body)
    except Exception as exc:
        return {
            "url": resp.url,
            "ok": False,
            "status": resp.status,
            "root_type": None,
            "url_count": 0,
            "child_sitemaps": 0,
            "lastmod_distribution": {},
            "sample_urls": [],
            "error": f"Invalid sitemap XML: {exc}",
        }

    all_urls: List[Tuple[str, Optional[str]]] = []
    child_count = 0

    if root_type == "sitemapindex":
        child_count = len(entries)
        for child_url, _ in entries[:MAX_CHILD_SITEMAPS]:
            try:
                child_resp = fetcher(child_url)
                if child_resp.status == 200:
                    _, child_entries = parse_sitemap_xml(child_resp.body)
                    all_urls.extend(child_entries)
            except Exception:
                continue
    else:
        all_urls = entries

    lastmod_counts = Counter(
        (lastmod[:10] if lastmod else "missing") for _, lastmod in all_urls
    )

    return {
        "url": resp.url,
        "ok": root_type in ("urlset", "sitemapindex") and (len(all_urls) > 0 or child_count > 0),
        "status": resp.status,
        "root_type": root_type,
        "url_count": len(all_urls),
        "child_sitemaps": child_count,
        "lastmod_distribution": dict(sorted(lastmod_counts.items())),
        "sample_urls": [u for u, _ in all_urls[:5]],
    }
