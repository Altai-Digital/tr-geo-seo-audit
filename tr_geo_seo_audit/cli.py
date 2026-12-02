"""Command-line interface for tr-geo-seo-audit."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Dict, List, Optional

from . import __version__
from .audit import audit_url
from .robots import TRACKED_BOTS
from .ssrf import DEFAULT_TIMEOUT_SECONDS, SsrfError


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tr-geo-seo-audit",
        description=(
            "Audit robots.txt, sitemap.xml, llms.txt, metadata, H1, canonical, "
            "hreflang, and JSON-LD structured data for SEO, GEO, and AEO readiness."
        ),
    )
    parser.add_argument("url", help="Public URL or domain to audit (e.g. https://altai.digital)")
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON report to stdout",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"Per-request timeout in seconds (default: {DEFAULT_TIMEOUT_SECONDS})",
    )
    parser.add_argument(
        "--no-sitemap",
        action="store_true",
        help="Skip sitemap.xml fetch and parsing",
    )
    parser.add_argument(
        "--min-score",
        type=int,
        default=0,
        help="Exit with code 1 if score is below this threshold (0-100)",
    )
    parser.add_argument(
        "-v",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def format_report(report: Dict[str, Any]) -> str:
    lines: List[str] = []
    lines.append(f"tr-geo-seo-audit report for {report['target']}")
    lines.append(f"Score: {report['score']}/100 (Grade {report['grade']})")
    lines.append("")

    robots = report["robots"]
    lines.append(
        f"1. robots.txt (status={robots.get('status')}, AI bots allowed={robots.get('ai_bots_allowed')}/{robots.get('ai_bots_total')})"
    )
    for bot in TRACKED_BOTS:
        b = robots.get("bots", {}).get(bot, {})
        tag = "PASS" if b.get("allowed") else "FAIL"
        rule = b.get("matched_rule") or "default allow"
        lines.append(f"   [{tag}] {bot}: {rule}")

    sitemap = report.get("sitemap")
    if sitemap is not None:
        lines.append("")
        lines.append(
            f"2. sitemap.xml (ok={sitemap.get('ok')}, status={sitemap.get('status')}, root={sitemap.get('root_type')}, urls={sitemap.get('url_count')})"
        )

    llms = report["llms_txt"]
    llms_full = report["llms_full_txt"]
    lines.append("")
    lines.append("3. AI Discovery Manifests")
    lines.append(
        f"   [{'PASS' if llms.get('ok') else 'FAIL'}] /llms.txt (status={llms.get('status')}, bytes={llms.get('bytes')}, links={llms.get('link_count')})"
    )
    lines.append(
        f"   [{'PASS' if llms_full.get('ok') else 'FAIL'}] /llms-full.txt (status={llms_full.get('status')}, bytes={llms_full.get('bytes')}, links={llms_full.get('link_count')})"
    )

    page = report["page"]
    lines.append("")
    lines.append(f"4. Page Audit (status={page.get('status')}, lang={page.get('html_lang')})")
    lines.append(f"   Title ({page.get('title_length', 0)} chars): {page.get('title')}")
    lines.append(
        f"   Description ({page.get('meta_description_length', 0)} chars): {page.get('meta_description')}"
    )
    headings = page.get("headings", {})
    lines.append(
        f"   Headings: H1={headings.get('h1_count', 0)}, H2={headings.get('h2_count', 0)} (question H2={headings.get('h2_question_count', 0)})"
    )
    canon = page.get("canonical", {})
    lines.append(
        f"   Canonical: {canon.get('primary')} (count={canon.get('count', 0)}, self={canon.get('is_self')})"
    )
    hl = page.get("hreflang", {})
    lines.append(
        f"   hreflang: count={hl.get('count', 0)}, x-default={hl.get('has_x_default')}, self={hl.get('has_self')}"
    )
    jld = page.get("json_ld", {})
    lines.append(
        f"   JSON-LD: blocks={jld.get('block_count', 0)}, invalid={jld.get('invalid_count', 0)}, types={jld.get('types', [])}"
    )

    findings = report.get("findings", [])
    if findings:
        lines.append("")
        lines.append("Findings:")
        for item in findings:
            lines.append(
                f"   - [{item['severity'].upper()}] {item['code']}: {item['message']}"
            )

    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.min_score < 0 or args.min_score > 100:
        sys.stderr.write("Error: --min-score must be between 0 and 100.\n")
        return 1

    try:
        report = audit_url(
            args.url,
            timeout=args.timeout,
            check_sitemap=not args.no_sitemap,
        )
    except SsrfError as exc:
        if args.json:
            sys.stdout.write(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False, indent=2) + "\n")
        else:
            sys.stderr.write(f"Error: {exc}\n")
        return 1
    except Exception as exc:
        if args.json:
            sys.stdout.write(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False, indent=2) + "\n")
        else:
            sys.stderr.write(f"Error: {exc}\n")
        return 1

    if args.json:
        sys.stdout.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    else:
        sys.stdout.write(format_report(report) + "\n")

    if report["score"] < args.min_score:
        return 1
    return 0
