"""A real, line-based robots.txt parser (RFC 9309 flavour).

Fixes the v0.1 regex parser, which:
  * assigned grouped ``User-agent`` lines to only the last agent,
  * broke on a leading BOM (U+FEFF),
  * did not treat ``Disallow: /*`` as ``Disallow: /``,
  * mis-resolved an ``Allow: /`` + ``Disallow: /`` tie (RFC 9309 → Allow wins),
  * was defeated by inline ``#`` comments, and
  * raised ``IndexError`` on a trailing empty ``User-agent:`` line.

Public surface:
    RobotsTxt.parse(text) -> RobotsTxt
    robots.can_fetch(useragent, path="/") -> bool
    robots.sitemaps -> list[str]
    robots.has_group(useragent) -> bool
"""
from __future__ import annotations

import re


def _strip_bom(text: str) -> str:
    if text and text[0] == "﻿":
        return text[1:]
    return text


def _match_len(pattern: str, path: str):
    """If ``pattern`` matches ``path`` (RFC 9309 wildcards), return its specificity
    length; else ``None``.

    Specificity length is the pattern length with a trailing ``*`` stripped and
    any ``$`` anchor removed — this makes ``Disallow: /*`` equivalent to
    ``Disallow: /`` (both length 1), so an ``Allow: /`` correctly ties and wins.
    An empty pattern is not a match (an empty Disallow imposes no restriction).
    """
    if pattern == "":
        return None
    anchored = pattern.endswith("$")
    core = pattern[:-1] if anchored else pattern
    regex = "^" + re.escape(core).replace(r"\*", ".*") + ("$" if anchored else "")
    try:
        if re.match(regex, path):
            eff = core.rstrip("*")
            return len(eff)
    except re.error:
        return None
    return None


class RobotsTxt:
    def __init__(self):
        # agent(lower) -> {"allow": [patterns], "disallow": [patterns]}
        self.groups: dict[str, dict[str, list]] = {}
        self.sitemaps: list[str] = []

    # ------------------------------------------------------------------ parse
    @classmethod
    def parse(cls, text) -> "RobotsTxt":
        r = cls()
        if not text:
            return r
        text = _strip_bom(text)

        current_agents: list[str] = []   # agents of the group currently accumulating
        seen_rule = False                # a rule was seen since the last new UA line

        for raw in text.splitlines():
            line = raw.split("#", 1)[0].strip()   # strip inline comment + surround ws
            if not line or ":" not in line:
                continue
            field, _, value = line.partition(":")
            field = field.strip().lower()
            value = value.strip()

            if field in ("user-agent", "useragent"):
                if not value:
                    continue  # empty UA token (e.g. trailing "User-agent:") → ignore
                if seen_rule:
                    # A rule already landed in this group; a fresh UA line starts a
                    # new group. Consecutive UA lines before any rule are grouped.
                    current_agents = []
                    seen_rule = False
                key = value.lower()
                current_agents.append(key)
                r.groups.setdefault(key, {"allow": [], "disallow": []})
            elif field in ("allow", "disallow"):
                if not current_agents:
                    continue  # rule before any user-agent → not attributable, ignore
                seen_rule = True
                for ag in current_agents:
                    r.groups[ag][field].append(value)
            elif field == "sitemap":
                if value:
                    r.sitemaps.append(value)
            # crawl-delay / host / other fields are ignored on purpose
        return r

    # ------------------------------------------------------------- group pick
    def has_group(self, useragent: str) -> bool:
        return self._group_for(useragent) is not None and self._matched_token(useragent) != "*"

    def _matched_token(self, useragent: str):
        ua = (useragent or "").lower()
        if ua in self.groups:
            return ua
        best, best_len = None, -1
        for ag in self.groups:
            if ag == "*":
                continue
            if ua.startswith(ag) or ag in ua:
                if len(ag) > best_len:
                    best, best_len = ag, len(ag)
        if best is not None:
            return best
        return "*" if "*" in self.groups else None

    def _group_for(self, useragent: str):
        tok = self._matched_token(useragent)
        if tok is None:
            return None
        return self.groups.get(tok)

    # --------------------------------------------------------------- can_fetch
    def can_fetch(self, useragent: str, path: str = "/") -> bool:
        """RFC 9309 longest-match resolution for a single path. Default-allow when
        no group or no rule applies; on an equal-length Allow/Disallow tie, Allow
        wins."""
        group = self._group_for(useragent)
        if group is None:
            return True
        if not path:
            path = "/"

        best_allow = -1
        best_disallow = -1
        for pat in group["allow"]:
            m = _match_len(pat, path)
            if m is not None and m > best_allow:
                best_allow = m
        for pat in group["disallow"]:
            m = _match_len(pat, path)
            if m is not None and m > best_disallow:
                best_disallow = m

        if best_disallow < 0:
            return True
        if best_allow < 0:
            return False
        return best_allow >= best_disallow

    def has_path_restrictions(self, useragent: str) -> bool:
        """True if the applicable group disallows any path (even if '/' is allowed)."""
        group = self._group_for(useragent)
        if not group:
            return False
        return any(p for p in group["disallow"])
