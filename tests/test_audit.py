from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stdout
from typing import Dict

from tr_geo_seo_audit.audit import audit_url
from tr_geo_seo_audit.cli import main as cli_main
from tr_geo_seo_audit.llms import inspect_llms_text
from tr_geo_seo_audit.page import analyze_html
from tr_geo_seo_audit.robots import analyze_robots
from tr_geo_seo_audit.sitemap import audit_sitemap
from tr_geo_seo_audit.ssrf import (
    FetchResponse,
    SsrfError,
    assert_safe_url,
    is_private_or_reserved_ip,
    normalize_url,
)


def _public_resolver(_host: str):
    return ["93.184.216.34"]


class TestSsrfProtection(unittest.TestCase):
    def test_private_and_reserved_ips_blocked(self) -> None:
        for ip in (
            "127.0.0.1",
            "10.0.0.1",
            "172.16.5.10",
            "192.168.1.50",
            "169.254.169.254",
            "100.64.0.1",
            "::1",
            "fe80::1",
            "fc00::1",
            "::ffff:127.0.0.1",
        ):
            self.assertTrue(is_private_or_reserved_ip(ip), f"Expected blocked IP: {ip}")

        self.assertFalse(is_private_or_reserved_ip("93.184.216.34"))
        self.assertFalse(is_private_or_reserved_ip("2606:2800:220:1:248:1893:25c8:1946"))

    def test_url_and_dns_rebinding_checks(self) -> None:
        with self.assertRaises(SsrfError):
            normalize_url("file:///etc/passwd")
        with self.assertRaises(SsrfError):
            normalize_url("https://user:pass@example.com")
        with self.assertRaises(SsrfError):
            assert_safe_url("http://localhost:8000")
        with self.assertRaises(SsrfError):
            assert_safe_url("http://127.0.0.1/")
        with self.assertRaises(SsrfError):
            assert_safe_url("https://internal.example", resolver=lambda _: ["10.20.30.40"])

        self.assertEqual(
            assert_safe_url("example.com", resolver=_public_resolver),
            "https://example.com/",
        )


class TestRobotsAndSitemap(unittest.TestCase):
    def test_robots_parsing_and_ai_bots(self) -> None:
        robots_txt = """
        User-agent: *
        Allow: /

        User-agent: GPTBot
        Disallow: /

        User-agent: ClaudeBot
        Allow: /

        Sitemap: https://example.com/sitemap.xml
        """
        res = analyze_robots(robots_txt, "/")
        self.assertFalse(res["bots"]["GPTBot"]["allowed"])
        self.assertTrue(res["bots"]["ClaudeBot"]["allowed"])
        self.assertTrue(res["bots"]["PerplexityBot"]["allowed"])
        self.assertEqual(res["ai_bots_allowed"], 4)
        self.assertEqual(res["sitemaps"], ["https://example.com/sitemap.xml"])

    def test_sitemap_index_and_urlset(self) -> None:
        index_xml = b"""<?xml version="1.0" encoding="UTF-8"?>
        <sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
          <sitemap><loc>https://example.com/sitemap-pages.xml</loc></sitemap>
        </sitemapindex>"""
        child_xml = b"""<?xml version="1.0" encoding="UTF-8"?>
        <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
          <url><loc>https://example.com/</loc><lastmod>2026-12-01</lastmod></url>
          <url><loc>https://example.com/hizmetler</loc><lastmod>2026-12-02</lastmod></url>
        </urlset>"""

        responses: Dict[str, FetchResponse] = {
            "https://example.com/sitemap.xml": FetchResponse(
                url="https://example.com/sitemap.xml",
                status=200,
                headers={"content-type": "application/xml"},
                body=index_xml,
                redirect_chain=[("https://example.com/sitemap.xml", 200)],
            ),
            "https://example.com/sitemap-pages.xml": FetchResponse(
                url="https://example.com/sitemap-pages.xml",
                status=200,
                headers={"content-type": "application/xml"},
                body=child_xml,
                redirect_chain=[("https://example.com/sitemap-pages.xml", 200)],
            ),
        }

        res = audit_sitemap("https://example.com/sitemap.xml", lambda u: responses[u])
        self.assertTrue(res["ok"])
        self.assertEqual(res["root_type"], "sitemapindex")
        self.assertEqual(res["child_sitemaps"], 1)
        self.assertEqual(res["url_count"], 2)
        self.assertEqual(res["lastmod_distribution"]["2026-12-01"], 1)


class TestHtmlAndLlms(unittest.TestCase):
    def test_llms_html_fallback_rejected(self) -> None:
        html_fallback = inspect_llms_text(
            "https://example.com/llms.txt",
            200,
            "text/html; charset=utf-8",
            b"<!doctype html><html><body>SPA</body></html>",
        )
        self.assertFalse(html_fallback["ok"])
        self.assertTrue(html_fallback["is_html_fallback"])

        valid_llms = inspect_llms_text(
            "https://example.com/llms.txt",
            200,
            "text/markdown; charset=utf-8",
            b"# Example Studio\n\n> Summary line.\n\n- [Home](https://example.com/)\n",
        )
        self.assertTrue(valid_llms["ok"])
        self.assertTrue(valid_llms["has_h1"])
        self.assertTrue(valid_llms["has_summary"])
        self.assertGreaterEqual(valid_llms["link_count"], 1)

    def test_html_metadata_headings_canonical_hreflang_and_jsonld(self) -> None:
        html = """<!doctype html>
        <html lang="tr">
        <head>
          <title>Kurumsal Yapay Zeka Otomasyonu ve SEO Rehberi</title>
          <meta name="description" content="Isletmeler icin teknik SEO, GEO ve AEO denetimi, yapay zeka gorunurlugu ve yapilandirilmis veri rehberi." />
          <link rel="canonical" href="https://example.com/" />
          <link rel="alternate" hreflang="tr" href="https://example.com/" />
          <link rel="alternate" hreflang="en" href="https://example.com/en" />
          <link rel="alternate" hreflang="x-default" href="https://example.com/" />
          <meta property="og:title" content="Example" />
          <meta property="og:image" content="https://example.com/og.png" />
          <meta name="twitter:card" content="summary_large_image" />
          <script type="application/ld+json">
          {
            "@context": "https://schema.org",
            "@graph": [
              {"@type": "Organization", "name": "Example"},
              {"@type": "FAQPage", "mainEntity": [{"@type": "Question", "name": "GEO nedir?"}]}
            ]
          }
          </script>
        </head>
        <body>
          <main>
            <h1>Kurumsal Yapay Zeka ve Arama Gorunurlugu</h1>
            <h2>GEO nedir?</h2>
            <h2>Neden onemlidir?</h2>
            <p>Ornek icerik metni burada yer alir.</p>
            <img src="/a.png" alt="Logo" />
            <img src="/b.png" />
          </main>
        </body>
        </html>"""

        result = analyze_html(html, "https://example.com/", {})
        self.assertEqual(result["html_lang"], "tr")
        self.assertTrue(result["canonical"]["is_self"])
        self.assertTrue(result["hreflang"]["has_x_default"])
        self.assertTrue(result["hreflang"]["has_self"])
        self.assertEqual(result["headings"]["h1_count"], 1)
        self.assertEqual(result["headings"]["h2_question_count"], 2)
        self.assertEqual(result["images"]["total"], 2)
        self.assertEqual(result["images"]["missing_alt"], 1)
        self.assertEqual(result["json_ld"]["types"], ["FAQPage", "Organization", "Question"])
        self.assertEqual(
            result["json_ld"]["types"], result["json_ld"]["types_regex_crosscheck"]
        )
        self.assertEqual(result["json_ld"]["faq_question_count"], 1)


class TestFullAuditAndCli(unittest.TestCase):
    def test_full_audit_returns_100_on_compliant_mock_site(self) -> None:
        mock_pages: Dict[str, FetchResponse] = {
            "https://example.com/robots.txt": FetchResponse(
                url="https://example.com/robots.txt",
                status=200,
                headers={"content-type": "text/plain"},
                body=b"User-agent: *\nAllow: /\nSitemap: https://example.com/sitemap.xml\n",
                redirect_chain=[("https://example.com/robots.txt", 200)],
            ),
            "https://example.com/sitemap.xml": FetchResponse(
                url="https://example.com/sitemap.xml",
                status=200,
                headers={"content-type": "application/xml"},
                body=b'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://example.com/</loc></url></urlset>',
                redirect_chain=[("https://example.com/sitemap.xml", 200)],
            ),
            "https://example.com/llms.txt": FetchResponse(
                url="https://example.com/llms.txt",
                status=200,
                headers={"content-type": "text/plain"},
                body=b"# Example\n\n> Summary\n\n- [Home](https://example.com/)\n",
                redirect_chain=[("https://example.com/llms.txt", 200)],
            ),
            "https://example.com/llms-full.txt": FetchResponse(
                url="https://example.com/llms-full.txt",
                status=200,
                headers={"content-type": "text/plain"},
                body=b"# Example Full\n\nhttps://example.com/\n",
                redirect_chain=[("https://example.com/llms-full.txt", 200)],
            ),
            "https://example.com/": FetchResponse(
                url="https://example.com/",
                status=200,
                headers={"content-type": "text/html; charset=utf-8"},
                body=(
                    b'<!doctype html><html lang="tr"><head>'
                    b"<title>Kurumsal SEO ve GEO Teknik Denetim Ornegi</title>"
                    b'<meta name="description" content="Kurumsal web siteleri icin teknik SEO, GEO ve AEO hazirlik kontrollerini kapsayan ornek aciklama metni.">'
                    b'<link rel="canonical" href="https://example.com/">'
                    b'<script type="application/ld+json">{"@type":"Organization","name":"Example"}</script>'
                    b"</head><body><main><h1>Ana Baslik</h1></main></body></html>"
                ),
                redirect_chain=[("https://example.com/", 200)],
            ),
        }

        report = audit_url(
            "https://example.com",
            fetcher=lambda u: mock_pages[u],
            resolver=_public_resolver,
        )
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["grade"], "A")
        self.assertEqual(report["findings"], [])

    def test_cli_blocks_ssrf_and_outputs_json_error(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli_main(["http://127.0.0.1", "--json"])
        self.assertEqual(code, 1)
        payload = json.loads(buf.getvalue())
        self.assertFalse(payload["ok"])
        self.assertIn("private or reserved IP", payload["error"])


if __name__ == "__main__":
    unittest.main()
