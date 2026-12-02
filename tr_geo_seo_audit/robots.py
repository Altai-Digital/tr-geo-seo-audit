"""RFC 9309 robots.txt parser for search and AI crawlers."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

TRACKED_BOTS: Tuple[str, ...] = (
    "Googlebot",
    "Bingbot",
    "GPTBot",
    "OAI-SearchBot",
    "ClaudeBot",
    "PerplexityBot",
    "Google-Extended",
)

AI_BOTS: Tuple[str, ...] = (
    "GPTBot",
    "OAI-SearchBot",
    "ClaudeBot",
    "PerplexityBot",
    "Google-Extended",
)


def parse_robots_txt(content: str) -> Dict[str, Any]:
    groups: List[Dict[str, Any]] = []
    sitemaps: List[str] = []

    current: Optional[Dict[str, Any]] = None
    seen_rule = False

    for raw_line in content.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue

        field, value = line.split(":", 1)
        field = field.strip().lower()
        value = value.strip()

        if field == "user-agent":
            if not value:
                continue
            if current is None or seen_rule:
                current = {"agents": [value.lower()], "rules": []}
                groups.append(current)
                seen_rule = False
            else:
                current["agents"].append(value.lower())
        elif field == "sitemap":
            if value and value not in sitemaps:
                sitemaps.append(value)
        elif field in ("allow", "disallow"):
            if current is None:
                continue
            seen_rule = True
            current["rules"].append((field, value))

    return {"groups": groups, "sitemaps": sitemaps}


def _matches_pattern(path: str, pattern: str) -> bool:
    if not pattern:
        return False
    anchored = pattern.endswith("$")
    core = pattern[:-1] if anchored else pattern
    parts = [re.escape(seg) for seg in core.split("*")]
    regex = "^" + ".*".join(parts) + ("$" if anchored else "")
    return re.match(regex, path) is not None


def evaluate_bot(parsed: Dict[str, Any], bot: str, path: str = "/") -> Dict[str, Any]:
    bot_lower = bot.lower()
    groups: List[Dict[str, Any]] = parsed["groups"]

    exact = [g for g in groups if bot_lower in g["agents"]]
    wildcard = [g for g in groups if "*" in g["agents"]]

    selected = exact if exact else wildcard
    matched_agent = bot if exact else ("*" if wildcard else None)

    best_rule: Optional[Tuple[str, str]] = None
    best_len = -1

    for group in selected:
        for directive, pattern in group["rules"]:
            if not pattern or not _matches_pattern(path, pattern):
                continue
            plen = len(pattern)
            if plen > best_len or (
                plen == best_len
                and directive == "allow"
                and best_rule is not None
                and best_rule[0] == "disallow"
            ):
                best_len = plen
                best_rule = (directive, pattern)

    if best_rule is None:
        return {
            "bot": bot,
            "allowed": True,
            "matched_agent": matched_agent,
            "matched_rule": None,
        }

    directive, pattern = best_rule
    label = "Allow" if directive == "allow" else "Disallow"
    return {
        "bot": bot,
        "allowed": directive == "allow",
        "matched_agent": matched_agent,
        "matched_rule": f"{label}: {pattern}",
    }


def analyze_robots(content: str, path: str = "/") -> Dict[str, Any]:
    parsed = parse_robots_txt(content)
    bots = {bot: evaluate_bot(parsed, bot, path) for bot in TRACKED_BOTS}
    ai_allowed = sum(1 for bot in AI_BOTS if bots[bot]["allowed"])
    return {
        "bots": bots,
        "ai_bots_allowed": ai_allowed,
        "ai_bots_total": len(AI_BOTS),
        "sitemaps": parsed["sitemaps"],
    }
