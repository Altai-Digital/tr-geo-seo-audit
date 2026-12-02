"""HTML page analyzer for SEO, GEO, and AEO signals (standard library only)."""

from __future__ import annotations

import json
import re
import urllib.parse
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Set

QUESTION_RE = re.compile(
    r"\?\s*$|^(nedir|nasıl|nasil|ne kadar|kaç|kac|hangi|kim|neden|niçin|nicin|what|how|why|when|which)\b",
    re.IGNORECASE,
)

ARTICLE_TYPES = frozenset({"Article", "BlogPosting", "NewsArticle", "TechArticle"})
SKIP_TEXT_TAGS = frozenset({"script", "style", "noscript", "template"})


def _flatten_jsonld(node: Any, out: List[Dict[str, Any]]) -> None:
    if isinstance(node, list):
        for item in node:
            _flatten_jsonld(item, out)
    elif isinstance(node, dict):
        if "@type" in node:
            out.append(node)
        for value in node.values():
            if isinstance(value, (list, dict)):
                _flatten_jsonld(value, out)


def _node_types(node: Dict[str, Any]) -> List[str]:
    raw = node.get("@type")
    if isinstance(raw, str) and raw.strip():
        return [raw.strip()]
    if isinstance(raw, list):
        return [str(x).strip() for x in raw if isinstance(x, str) and x.strip()]
    return []


class _SeoHtmlParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.html_lang: Optional[str] = None
        self.title_chunks: List[str] = []
        self._in_title = False

        self.meta_description: Optional[str] = None
        self.meta_robots: Optional[str] = None
        self.og_title = False
        self.og_image = False
        self.twitter_card = False

        self.canonicals: List[str] = []
        self.hreflang: Dict[str, str] = {}

        self.h1_list: List[str] = []
        self.h2_list: List[str] = []
        self._heading_tag: Optional[str] = None
        self._heading_buf: List[str] = []

        self.has_main = False
        self._in_main_depth = 0
        self._in_body_depth = 0
        self._skip_depth = 0
        self._main_words: List[str] = []
        self._body_words: List[str] = []

        self.img_total = 0
        self.img_missing_alt = 0
        self.img_empty_alt = 0

        self.jsonld_blocks: List[str] = []
        self._in_jsonld = False
        self._jsonld_buf: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        attr_map: Dict[str, Optional[str]] = {k.lower(): v for k, v in attrs}

        if t == "html" and self.html_lang is None:
            lang = attr_map.get("lang")
            if lang:
                self.html_lang = lang.strip()

        elif t == "title":
            self._in_title = True

        elif t == "meta":
            name = (attr_map.get("name") or "").strip().lower()
            prop = (attr_map.get("property") or "").strip().lower()
            content = (attr_map.get("content") or "").strip()
            if name == "description" and self.meta_description is None:
                self.meta_description = content
            elif name == "robots" and self.meta_robots is None:
                self.meta_robots = content
            elif name == "twitter:card" and content:
                self.twitter_card = True
            if prop == "og:title" and content:
                self.og_title = True
            elif prop == "og:image" and content:
                self.og_image = True

        elif t == "link":
            rel_tokens = (attr_map.get("rel") or "").lower().split()
            href = (attr_map.get("href") or "").strip()
            if "canonical" in rel_tokens and href:
                self.canonicals.append(href)
            if "alternate" in rel_tokens and href:
                hl = (attr_map.get("hreflang") or "").strip()
                if hl:
                    self.hreflang[hl] = href

        elif t == "script":
            stype = (attr_map.get("type") or "").lower()
            if "ld+json" in stype:
                self._in_jsonld = True
                self._jsonld_buf = []
            self._skip_depth += 1

        elif t in SKIP_TEXT_TAGS:
            self._skip_depth += 1

        elif t == "main":
            self.has_main = True
            self._in_main_depth += 1

        elif t == "body":
            self._in_body_depth += 1

        elif t in ("h1", "h2"):
            self._heading_tag = t
            self._heading_buf = []

        elif t == "img":
            self.img_total += 1
            if "alt" not in attr_map or attr_map["alt"] is None:
                self.img_missing_alt += 1
            elif attr_map["alt"].strip() == "":
                self.img_empty_alt += 1

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self._in_title = False
        elif t == "script":
            if self._in_jsonld:
                self.jsonld_blocks.append("".join(self._jsonld_buf).strip())
                self._in_jsonld = False
                self._jsonld_buf = []
            if self._skip_depth > 0:
                self._skip_depth -= 1
        elif t in SKIP_TEXT_TAGS:
            if self._skip_depth > 0:
                self._skip_depth -= 1
        elif t == "main":
            if self._in_main_depth > 0:
                self._in_main_depth -= 1
        elif t == "body":
            if self._in_body_depth > 0:
                self._in_body_depth -= 1
        elif t in ("h1", "h2") and self._heading_tag == t:
            text = " ".join("".join(self._heading_buf).split())
            if t == "h1":
                self.h1_list.append(text)
            else:
                self.h2_list.append(text)
            self._heading_tag = None
            self._heading_buf = []

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title_chunks.append(data)
        if self._in_jsonld:
            self._jsonld_buf.append(data)
        if self._heading_tag is not None:
            self._heading_buf.append(data)
        if self._skip_depth == 0:
            tokens = data.split()
            if tokens:
                if self._in_main_depth > 0:
                    self._main_words.extend(tokens)
                if self._in_body_depth > 0:
                    self._body_words.extend(tokens)


def _normalize_comparable_url(raw_url: str, base_url: str) -> str:
    resolved = urllib.parse.urljoin(base_url, raw_url)
    parts = urllib.parse.urlsplit(resolved)
    path = parts.path.rstrip("/") or "/"
    return urllib.parse.urlunsplit(
        (parts.scheme.lower(), parts.netloc.lower(), path, parts.query, "")
    )


def analyze_html(
    html: str,
    page_url: str,
    headers: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    parser = _SeoHtmlParser()
    parser.feed(html)
    parser.close()

    hdrs = {k.lower(): v for k, v in (headers or {}).items()}
    title = " ".join("".join(parser.title_chunks).split()) or None
    desc = parser.meta_description if parser.meta_description else None

    norm_page_url = _normalize_comparable_url(page_url, page_url)
    canonical_primary = parser.canonicals[0] if parser.canonicals else None
    is_self_canonical = False
    if len(parser.canonicals) == 1 and canonical_primary:
        is_self_canonical = (
            _normalize_comparable_url(canonical_primary, page_url) == norm_page_url
        )

    hreflang_norm_values = {
        _normalize_comparable_url(href, page_url) for href in parser.hreflang.values()
    }
    hreflang_has_self = bool(parser.hreflang) and (norm_page_url in hreflang_norm_values)

    # JSON-LD structural parsing + independent regex cross-check
    jsonld_types: Set[str] = set()
    jsonld_invalid = 0
    faq_questions = 0
    articles: List[Dict[str, bool]] = []

    for block in parser.jsonld_blocks:
        if not block:
            jsonld_invalid += 1
            continue
        try:
            parsed_obj = json.loads(block)
        except Exception:
            jsonld_invalid += 1
            continue

        flat_nodes: List[Dict[str, Any]] = []
        _flatten_jsonld(parsed_obj, flat_nodes)
        for node in flat_nodes:
            ntypes = _node_types(node)
            for nt in ntypes:
                jsonld_types.add(nt)
            if "FAQPage" in ntypes:
                main_entity = node.get("mainEntity") or []
                if isinstance(main_entity, dict):
                    main_entity = [main_entity]
                if isinstance(main_entity, list):
                    faq_questions += sum(
                        1
                        for item in main_entity
                        if isinstance(item, dict) and "Question" in _node_types(item)
                    )
            if set(ntypes) & ARTICLE_TYPES:
                articles.append(
                    {
                        "has_author": bool(node.get("author")),
                        "has_date_published": bool(node.get("datePublished")),
                        "has_date_modified": bool(node.get("dateModified")),
                    }
                )

    regex_types: Set[str] = set()
    for script_body in re.findall(
        r"<script[^>]*ld\+json[^>]*>(.*?)</script>", html, re.DOTALL | re.IGNORECASE
    ):
        for match in re.finditer(
            r"""["']@type["']\s*:\s*(\[[^\]]*\]|["'][^"']+["'])""", script_body
        ):
            for token in re.findall(r"[A-Za-z][A-Za-z0-9]*", match.group(1)):
                regex_types.add(token)

    word_list = parser._main_words if parser._main_words else parser._body_words
    h2_question_count = sum(1 for h in parser.h2_list if QUESTION_RE.search(h.strip()))

    x_robots = hdrs.get("x-robots-tag")
    is_noindex = bool(
        (parser.meta_robots and "noindex" in parser.meta_robots.lower())
        or (x_robots and "noindex" in x_robots.lower())
    )

    return {
        "url": page_url,
        "html_lang": parser.html_lang,
        "title": title,
        "title_length": len(title) if title else 0,
        "meta_description": desc,
        "meta_description_length": len(desc) if desc else 0,
        "meta_robots": parser.meta_robots,
        "x_robots_tag": x_robots,
        "is_noindex": is_noindex,
        "canonical": {
            "primary": canonical_primary,
            "all": parser.canonicals,
            "count": len(parser.canonicals),
            "is_self": is_self_canonical,
        },
        "hreflang": {
            "entries": parser.hreflang,
            "count": len(parser.hreflang),
            "has_x_default": "x-default" in parser.hreflang,
            "has_self": hreflang_has_self,
        },
        "headings": {
            "h1": parser.h1_list,
            "h1_count": len(parser.h1_list),
            "h2_count": len(parser.h2_list),
            "h2_question_count": h2_question_count,
        },
        "content": {
            "has_main_landmark": parser.has_main,
            "word_count": len(word_list),
        },
        "social": {
            "og_title": parser.og_title,
            "og_image": parser.og_image,
            "twitter_card": parser.twitter_card,
        },
        "images": {
            "total": parser.img_total,
            "missing_alt": parser.img_missing_alt,
            "empty_alt": parser.img_empty_alt,
        },
        "json_ld": {
            "block_count": len(parser.jsonld_blocks),
            "invalid_count": jsonld_invalid,
            "types": sorted(jsonld_types),
            "types_regex_crosscheck": sorted(regex_types),
            "faq_question_count": faq_questions,
            "articles": articles,
        },
    }
