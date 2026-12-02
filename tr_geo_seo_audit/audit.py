"""Orchestrator combining robots.txt, sitemap.xml, llms.txt, and HTML audits."""

from __future__ import annotations

import datetime
import urllib.parse
from typing import Any, Dict, List, Optional

from .llms import audit_llms_file, looks_like_html
from .page import analyze_html
from .robots import AI_BOTS, analyze_robots
from .sitemap import audit_sitemap
from .ssrf import (
    DEFAULT_TIMEOUT_SECONDS,
    FetcherFn,
    ResolverFn,
    SsrfError,
    assert_safe_url,
    normalize_url,
    safe_fetch,
)


def _evaluate_findings_and_score(
    robots_data: Dict[str, Any],
    sitemap_data: Optional[Dict[str, Any]],
    llms_data: Dict[str, Any],
    llms_full_data: Dict[str, Any],
    page_data: Dict[str, Any],
) -> tuple[int, str, List[Dict[str, str]]]:
    score = 0
    findings: List[Dict[str, str]] = []

    # 1. robots.txt & AI bots (20 pts)
    if robots_data.get("ok"):
        score += 5
    else:
        findings.append(
            {
                "severity": "warning",
                "code": "robots_missing",
                "message": f"robots.txt is missing or invalid (status={robots_data.get('status')}).",
            }
        )

    ai_allowed = int(robots_data.get("ai_bots_allowed", 0))
    score += ai_allowed * 3  # up to 15 pts for 5 AI bots
    bots_map = robots_data.get("bots", {})
    blocked_ai = [b for b in AI_BOTS if not bots_map.get(b, {}).get("allowed", False)]
    if blocked_ai:
        findings.append(
            {
                "severity": "critical",
                "code": "ai_bots_blocked",
                "message": f"AI crawlers blocked in robots.txt: {', '.join(blocked_ai)}.",
            }
        )

    # 2. sitemap.xml (10 pts)
    if sitemap_data is not None:
        if sitemap_data.get("ok"):
            score += 10
        else:
            findings.append(
                {
                    "severity": "warning",
                    "code": "sitemap_missing_or_invalid",
                    "message": f"sitemap.xml is missing or unreadable (status={sitemap_data.get('status')}).",
                }
            )
    else:
        score += 10  # skipped by flag

    # 3. /llms.txt & /llms-full.txt (20 pts)
    if llms_data.get("ok"):
        score += 15
    else:
        reason = "HTML fallback" if llms_data.get("is_html_fallback") else f"status={llms_data.get('status')}"
        findings.append(
            {
                "severity": "warning",
                "code": "llms_txt_missing",
                "message": f"/llms.txt is not available ({reason}).",
            }
        )
    if llms_full_data.get("ok"):
        score += 5
    else:
        findings.append(
            {
                "severity": "info",
                "code": "llms_full_txt_missing",
                "message": "/llms-full.txt is not available.",
            }
        )

    # 4. Page metadata, H1, canonical, hreflang, JSON-LD (50 pts)
    if page_data.get("status") != 200:
        findings.append(
            {
                "severity": "critical",
                "code": "page_non_200",
                "message": f"Target page returned HTTP {page_data.get('status')}.",
            }
        )
    else:
        if page_data.get("is_noindex"):
            findings.append(
                {
                    "severity": "critical",
                    "code": "page_noindex",
                    "message": "Target page has a noindex directive.",
                }
            )

        # Title (10 pts)
        tlen = int(page_data.get("title_length", 0))
        if 30 <= tlen <= 60:
            score += 10
        elif tlen > 0:
            score += 6
            findings.append(
                {
                    "severity": "warning",
                    "code": "title_length",
                    "message": f"Title length is {tlen} chars (recommended 30-60).",
                }
            )
        else:
            findings.append(
                {
                    "severity": "critical",
                    "code": "title_missing",
                    "message": "Missing <title> tag.",
                }
            )

        # Meta description (10 pts)
        dlen = int(page_data.get("meta_description_length", 0))
        if 70 <= dlen <= 160:
            score += 10
        elif dlen > 0:
            score += 6
            findings.append(
                {
                    "severity": "warning",
                    "code": "meta_description_length",
                    "message": f"Meta description length is {dlen} chars (recommended 70-160).",
                }
            )
        else:
            findings.append(
                {
                    "severity": "warning",
                    "code": "meta_description_missing",
                    "message": "Missing <meta name='description'> tag.",
                }
            )

        # H1 (10 pts)
        h1_count = int(page_data.get("headings", {}).get("h1_count", 0))
        if h1_count == 1:
            score += 10
        elif h1_count == 0:
            findings.append(
                {
                    "severity": "critical",
                    "code": "h1_missing",
                    "message": "No <h1> heading found on the page.",
                }
            )
        else:
            score += 5
            findings.append(
                {
                    "severity": "warning",
                    "code": "h1_multiple",
                    "message": f"Multiple <h1> headings found ({h1_count}).",
                }
            )

        # Canonical (10 pts)
        canon = page_data.get("canonical", {})
        if canon.get("count") == 1 and canon.get("is_self"):
            score += 10
        elif canon.get("count") == 1:
            score += 6
            findings.append(
                {
                    "severity": "info",
                    "code": "canonical_non_self",
                    "message": f"Canonical points to a different URL: {canon.get('primary')}",
                }
            )
        else:
            findings.append(
                {
                    "severity": "warning",
                    "code": "canonical_missing_or_multiple",
                    "message": f"Expected 1 canonical link tag, found {canon.get('count', 0)}.",
                }
            )

        # JSON-LD (10 pts)
        json_ld = page_data.get("json_ld", {})
        if json_ld.get("block_count", 0) > 0 and json_ld.get("invalid_count", 0) == 0:
            score += 10
        elif json_ld.get("invalid_count", 0) > 0:
            findings.append(
                {
                    "severity": "warning",
                    "code": "jsonld_invalid",
                    "message": f"Found {json_ld.get('invalid_count')} invalid JSON-LD script block(s).",
                }
            )
        else:
            findings.append(
                {
                    "severity": "warning",
                    "code": "jsonld_missing",
                    "message": "No JSON-LD structured data found.",
                }
            )

        # hreflang advisory checks
        hreflang = page_data.get("hreflang", {})
        if hreflang.get("count", 0) > 0:
            if not hreflang.get("has_x_default"):
                findings.append(
                    {
                        "severity": "info",
                        "code": "hreflang_missing_x_default",
                        "message": "hreflang links exist but x-default is missing.",
                    }
                )
            if not hreflang.get("has_self"):
                findings.append(
                    {
                        "severity": "warning",
                        "code": "hreflang_missing_self",
                        "message": "hreflang map does not contain a self-referencing entry.",
                    }
                )

    grade = (
        "A"
        if score >= 90
        else "B"
        if score >= 75
        else "C"
        if score >= 60
        else "D"
        if score >= 40
        else "F"
    )
    return score, grade, findings


def audit_url(
    raw_url: str,
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    check_sitemap: bool = True,
    fetcher: Optional[FetcherFn] = None,
    resolver: Optional[ResolverFn] = None,
) -> Dict[str, Any]:
    target = normalize_url(raw_url)
    assert_safe_url(target, resolver=resolver)

    fetch_fn: FetcherFn = fetcher or (
        lambda u: safe_fetch(u, timeout=timeout, resolver=resolver)
    )

    parts = urllib.parse.urlsplit(target)
    origin = f"{parts.scheme}://{parts.netloc}"
    target_path = parts.path or "/"

    # 1. robots.txt
    robots_url = f"{origin}/robots.txt"
    try:
        robots_resp = fetch_fn(robots_url)
        robots_text = robots_resp.text
        is_robots_html = looks_like_html(
            robots_resp.headers.get("content-type"), robots_text
        )
        if robots_resp.status == 200 and not is_robots_html:
            robots_parsed = analyze_robots(robots_text, target_path)
            robots_data: Dict[str, Any] = {
                "url": robots_resp.url,
                "ok": True,
                "status": robots_resp.status,
                **robots_parsed,
            }
        else:
            robots_parsed = analyze_robots("", target_path)
            robots_data = {
                "url": robots_resp.url,
                "ok": False,
                "status": robots_resp.status,
                **robots_parsed,
            }
    except SsrfError:
        raise
    except Exception as exc:
        robots_parsed = analyze_robots("", target_path)
        robots_data = {
            "url": robots_url,
            "ok": False,
            "status": None,
            **robots_parsed,
            "ai_bots_allowed": 0,
            "error": str(exc),
        }

    # 2. sitemap.xml
    sitemap_data: Optional[Dict[str, Any]] = None
    if check_sitemap:
        declared_sitemaps = robots_data.get("sitemaps") or []
        sitemap_url = declared_sitemaps[0] if declared_sitemaps else f"{origin}/sitemap.xml"
        sitemap_data = audit_sitemap(sitemap_url, fetch_fn)

    # 3. /llms.txt & /llms-full.txt
    llms_data = audit_llms_file(f"{origin}/llms.txt", fetch_fn)
    llms_full_data = audit_llms_file(f"{origin}/llms-full.txt", fetch_fn)

    # 4. Target HTML page
    try:
        page_resp = fetch_fn(target)
        page_data = analyze_html(page_resp.text, page_resp.url, page_resp.headers)
        page_data["status"] = page_resp.status
        page_data["bytes"] = len(page_resp.body)
        page_data["redirect_chain"] = [
            {"url": u, "status": st} for u, st in page_resp.redirect_chain
        ]
    except SsrfError:
        raise
    except Exception as exc:
        page_data = {
            "url": target,
            "status": None,
            "bytes": 0,
            "error": str(exc),
        }

    score, grade, findings = _evaluate_findings_and_score(
        robots_data, sitemap_data, llms_data, llms_full_data, page_data
    )

    return {
        "target": target,
        "origin": origin,
        "checked_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "score": score,
        "grade": grade,
        "robots": robots_data,
        "sitemap": sitemap_data,
        "llms_txt": llms_data,
        "llms_full_txt": llms_full_data,
        "page": page_data,
        "findings": findings,
    }
