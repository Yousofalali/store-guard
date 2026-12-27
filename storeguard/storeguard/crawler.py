# -*- coding: utf-8 -*-
"""Store Guard — page acquisition. Offline fixture mode (dir of files) or live mode (httpx).

Live mode is written to be a well-behaved auditor: it identifies itself with a real
contact line, honours the target's robots.txt for its own user-agent (unless the
operator records an explicit consent override) — reading it before any other
request and not auditing a store that disallows its homepage — waits politely
between requests, stays on the target host, refuses non-public / non-HTTPS targets and re-validates
every redirect hop, rebases onto the final host after redirects, and applies
a body-size cap and a total-time budget. Pure helpers here are unit-tested offline;
the networked path is exercised on the operator's machine against engaged stores.
"""
from __future__ import annotations

import ipaddress
import os
import re
import socket
import time
import types
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse, urlsplit


@dataclass
class Snapshot:
    """Everything the checks need, regardless of acquisition mode."""
    base_url: str = ""
    home_html: str = ""
    product_html: str = ""          # first product page found (or provided fixture)
    collection_html: str = ""       # one category/collection page (optional)
    robots_txt: str | None = None   # None = missing/unusable
    llms_txt: str | None = None
    sitemap_xml: str | None = None
    fetched: dict = field(default_factory=dict)   # url -> {status, type, final}
    mode: str = "offline"
    platform: str | None = None            # set by checks.run_all
    robots_status: str | None = None       # "5xx" on a server error; "unreachable" when no
                                           # answer was obtained (network error, refused
                                           # redirect, bot challenge, budget exhausted)
    consent_override: bool = False         # operator recorded consent to ignore robots
    robots_blocked: bool = False           # robots.txt disallows our UA from the homepage:
                                           # nothing was audited (callers must not score)


# ------------------------------------------------------------------ target safety
# Ported from the hardened v0.2 line (salvage/v0.2-hardened-fulfillment). Live mode
# fetches whatever URL a customer submits; without this a target of
# http://169.254.169.254 (or a public store that 302s there) turned the operator's
# machine into a blind-GET SSRF proxy whose statuses landed in the deliverable.
class UnsafeTargetError(ValueError):
    """Raised before a live request can reach a non-public or non-HTTPS target."""


class ResponseLimitError(ValueError):
    """A response cannot be safely read within the acquisition body limit."""


@dataclass
class _FetchedResponse:
    status_code: int
    headers: object
    url: object
    content: bytes


def _bounded_get(client, url, max_bytes):
    """Read at most max_bytes, closing the network stream on every exit.

    Request identity encoding and read raw chunks: an origin that ignores it is
    refused rather than allowing a compressed body to expand before our cap.
    Redirect/error bodies are unused by acquisition and need not be downloaded.
    """
    with client.stream("GET", url, follow_redirects=False,
                       headers={"Accept-Encoding": "identity"}) as response:
        if response.status_code != 200:
            return _FetchedResponse(response.status_code, response.headers,
                                    response.url, b"")
        encoding = response.headers.get("content-encoding", "identity").strip().lower()
        if encoding not in ("", "identity"):
            raise ResponseLimitError("origin ignored identity content encoding")
        length = response.headers.get("content-length", "").strip()
        if length.isdecimal() and int(length) > max_bytes:
            raise ResponseLimitError("response exceeds body limit")
        content = bytearray()
        for chunk in response.iter_raw():
            if len(chunk) > max_bytes - len(content):
                raise ResponseLimitError("response exceeds body limit")
            content.extend(chunk)
        return _FetchedResponse(response.status_code, response.headers,
                                response.url, bytes(content))


_REDIRECT_STATUSES = {301, 302, 303, 307, 308}


def validate_public_https_url(url: str, resolver=None) -> str:
    """Fail closed unless ``url`` is HTTPS and resolves only to public IPs.

    The resolver is injectable for deterministic tests. Every DNS answer must be
    globally routable; mixed public/private answers are refused so a private
    address cannot hide behind a public one.
    """
    value = str(url).strip()
    try:
        parsed = urlparse(value)
        port = parsed.port or 443
    except ValueError as exc:
        raise UnsafeTargetError(f"invalid target URL: {value}") from exc
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise UnsafeTargetError("live targets must be absolute HTTPS URLs")
    if parsed.username is not None or parsed.password is not None:
        raise UnsafeTargetError("target URL must not contain credentials")

    hostname = parsed.hostname.rstrip(".")
    if hostname.lower() == "localhost" or hostname.lower().endswith(".localhost"):
        raise UnsafeTargetError(f"target host is not public: {hostname}")

    resolve_public_addresses(hostname, port, resolver=resolver)
    return value


def resolve_public_addresses(hostname: str, port: int, *, resolver=None) -> list[str]:
    """Resolve ``hostname`` once and return its addresses, refusing unless EVERY
    answer is globally routable (mixed public/private answers are refused)."""
    hostname = str(hostname).rstrip(".")
    if hostname.lower() == "localhost" or hostname.lower().endswith(".localhost"):
        raise UnsafeTargetError(f"target host is not public: {hostname}")
    addresses = []
    literal = hostname.strip("[]").split("%", 1)[0]
    try:
        addresses.append(ipaddress.ip_address(literal))
    except ValueError:
        resolver_fn = resolver or socket.getaddrinfo
        try:
            answers = resolver_fn(hostname, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise UnsafeTargetError(f"target host did not resolve: {hostname}") from exc
        for answer in answers:
            try:
                addresses.append(ipaddress.ip_address(answer[4][0].split("%", 1)[0]))
            except (IndexError, TypeError, ValueError) as exc:
                raise UnsafeTargetError(f"resolver returned an invalid address for {hostname}") from exc

    if not addresses:
        raise UnsafeTargetError(f"target host did not resolve: {hostname}")
    refused = sorted(
        str(address)
        for address in addresses
        if not address.is_global or address.is_multicast or address.is_unspecified
    )
    if refused:
        raise UnsafeTargetError(
            f"target host resolves to non-public address(es): {', '.join(refused)}"
        )
    return [str(address) for address in addresses]


class _PinnedNetworkBackend:
    """httpcore network backend that resolves, validates and connects in ONE step.

    validate_public_https_url() checks a host before each request, but the HTTP
    client would otherwise resolve the name again when it connects. A DNS answer
    that changes in between (DNS rebinding) would then reach a private address.
    Here resolution, validation and connection happen in one step, so the socket
    only ever opens to an address that passed validation; TLS still verifies the
    certificate against the original hostname.
    """

    def __init__(self, inner, resolver=None):
        self._inner = inner
        self._resolver = resolver

    def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        import httpcore

        if isinstance(host, (bytes, bytearray)):
            host = bytes(host).decode("ascii")
        try:
            addresses = resolve_public_addresses(host, port, resolver=self._resolver)
        except UnsafeTargetError as exc:
            raise httpcore.ConnectError(f"refused non-public connection: {exc}") from exc
        last_error = None
        for address in addresses:
            try:
                return self._inner.connect_tcp(
                    address, port, timeout=timeout,
                    local_address=local_address, socket_options=socket_options,
                )
            except Exception as exc:  # noqa: BLE001 - try the next validated address
                last_error = exc
        raise last_error

    def connect_unix_socket(self, *_args, **_kwargs):
        raise UnsafeTargetError("unix sockets are never a live audit target")

    def sleep(self, seconds):
        self._inner.sleep(seconds)


def _pinned_transport(httpx_module, resolver=None):
    """An httpx transport whose every connection goes through _PinnedNetworkBackend.

    httpx exposes no public hook for the network backend, so this sets the
    connection pool's backend directly. If that layout ever changes, the live crawl
    fails closed rather than silently running without the pin."""
    import httpcore

    try:
        major = int(str(getattr(httpcore, "__version__", "0")).split(".", 1)[0])
    except ValueError:
        major = 0
    if major < 1:
        raise UnsafeTargetError(
            f"httpcore {getattr(httpcore, '__version__', '?')} is too old for the DNS-rebinding "
            "pin; install httpcore>=1.0 (see requirements.txt)"
        )
    transport = httpx_module.HTTPTransport(retries=0)
    pool = getattr(transport, "_pool", None)
    if pool is None or not hasattr(pool, "_network_backend"):
        raise UnsafeTargetError(
            "cannot pin connections to validated addresses with this httpx/httpcore version"
        )
    pool._network_backend = _PinnedNetworkBackend(httpcore.SyncBackend(), resolver=resolver)
    return transport


def live_client_kwargs(httpx_module, *, timeout: float, headers: dict, resolver=None) -> dict:
    """Keyword arguments for every live-audit ``httpx.Client``.

    With the real httpx module, connections go through the pinned transport and env
    proxies are ignored: a proxy transport resolves names itself, bypassing the pin.
    (Tests substitute a fake client object that never opens sockets.)"""
    kwargs = {"follow_redirects": False, "timeout": timeout, "headers": dict(headers)}
    if isinstance(httpx_module, types.ModuleType):
        kwargs["transport"] = _pinned_transport(httpx_module, resolver=resolver)
        kwargs["trust_env"] = False
    return kwargs


def _authority(u: str) -> str:
    p = urlparse(u)
    return f"{p.scheme.lower()}://{(p.hostname or '').lower()}:{p.port or 443}"


def safe_get(client, url: str, *, resolver=None, max_redirects: int = 5,
             stop_on_redirect: bool = False, hop_delay: float = 0.0, may_follow=None,
             max_bytes: int = 3_000_000):
    """GET a public HTTPS URL, validating DNS before every redirect hop.

    With ``stop_on_redirect`` the first redirect is returned unfollowed, so the
    caller can check the destination against robots.txt (reading the destination
    authority's robots.txt first) before requesting it. Otherwise every further hop
    waits ``hop_delay`` seconds (the politeness throttle applies per request, not
    per call), and a hop that ``may_follow(url)`` rejects is returned unfollowed."""
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")
    current = str(url)
    for redirect_count in range(max_redirects + 1):
        current = validate_public_https_url(current, resolver=resolver)
        if redirect_count and hop_delay > 0:
            time.sleep(hop_delay)
        response = _bounded_get(client, current, max_bytes)
        if response.status_code not in _REDIRECT_STATUSES:
            return response
        location = response.headers.get("location")
        if not location:
            return response
        response_url = str(getattr(response, "url", current) or current)
        target = urljoin(response_url, location)
        if stop_on_redirect or may_follow is not None:
            # An unsafe destination is refused loudly even when it would not be followed.
            validate_public_https_url(target, resolver=resolver)
            if stop_on_redirect or not may_follow(target):
                return response
        if redirect_count >= max_redirects:
            raise UnsafeTargetError(f"too many redirects from target: {url}")
        current = target
    raise UnsafeTargetError(f"too many redirects from target: {url}")


# ------------------------------------------------------------------ decoding
def _decode_bytes(raw: bytes, declared: str | None = None) -> str:
    """Decode bytes tolerantly: declared charset → utf-8 (BOM-aware) → cp1256 →
    latin-1 (never raises). cp1256 (Windows Arabic) is common on legacy stores."""
    encs = []
    if declared:
        encs.append(declared)
    encs += ["utf-8-sig", "utf-8", "cp1256"]
    for enc in encs:
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("latin-1", errors="replace")


_META_CHARSET_RE = re.compile(rb"""<meta[^>]+charset=["']?\s*([a-zA-Z0-9_\-]+)""", re.I)


def _sniff_charset(raw: bytes, content_type: str | None) -> str | None:
    if content_type:
        m = re.search(r"charset=([a-zA-Z0-9_\-]+)", content_type, re.I)
        if m:
            return m.group(1)
    m = _META_CHARSET_RE.search(raw[:2048])
    if m:
        try:
            return m.group(1).decode("ascii")
        except Exception:
            return None
    return None


# ------------------------------------------------------------------ offline
def load_offline(fixture_dir: str) -> Snapshot:
    def rd(name):
        p = os.path.join(fixture_dir, name)
        if os.path.exists(p):
            with open(p, "rb") as fh:
                return _decode_bytes(fh.read())
        return None

    snap = Snapshot(
        base_url=f"fixture://{os.path.basename(os.path.abspath(fixture_dir))}",
        home_html=rd("index.html") or "",
        product_html=rd("product.html") or "",
        collection_html=rd("collection.html") or "",
        robots_txt=rd("robots.txt"),
        llms_txt=rd("llms.txt"),
        sitemap_xml=rd("sitemap.xml"),
        mode="offline",
    )
    return snap


# ------------------------------------------------------------------ live helpers
# Generic product paths, plus the Salla/Zid form `/{lang}/{slug}/p1419879677`
# where the id is glued to the `p` with no delimiter — the generic branch below
# requires a delimiter after `p`, so managed storefronts matched nothing.
_PRODUCT_PATH_RE = re.compile(
    r"/(p|product|products|item|items|details)(/|-|\?|$)"
    r"|/p\d{4,}(/|\?|$)",
    re.I,
)
# On Salla/Zid, `/p/<text-slug>` is an informational PAGE (about-us, locations,
# legal-privacy, من-نحن), never a product; products are `/p<digits>`. We cannot
# enumerate every page slug — including Arabic ones — so instead of blacklisting
# we RANK: id-bearing product URLs win, explicit /product(s)/ paths next, and a
# bare `/p/<text-slug>` sinks to the bottom and is only probed if nothing better
# exists. This stopped the engine grading an "about us" page as a product page.
_ID_PRODUCT_RE = re.compile(r"/p\d{4,}(/|\?|$)", re.I)
_TEXT_PAGE_RE = re.compile(r"/p/(?!\d)[^/]+/?$", re.I)


def _product_priority(url: str) -> int:
    path = urlparse(url).path
    if _ID_PRODUCT_RE.search(path):
        return 0
    if re.search(r"/(product|products|item|items|details)(/|-|\?|$)", path, re.I):
        return 1
    if _TEXT_PAGE_RE.search(path):
        return 3
    return 2


def _same_host(base_netloc: str, url: str) -> bool:
    """True if ``url`` targets ``base_netloc`` (or is relative). Prevents the v0.1
    bug where '/p/' matched instagram.com/p/… and third parties were fetched.

    Compares parsed hostnames and refuses any URL carrying userinfo: splitting the
    raw netloc on ':' read ``https://shop.example:x@evil.example/`` as shop.example."""
    try:
        p = urlparse(url)
        if not p.netloc:
            return True
        if p.username is not None or p.password is not None:
            return False
        host = (p.hostname or "").rstrip(".").lower()
        base_host = (urlparse("//" + base_netloc).hostname or "").rstrip(".").lower()
    except Exception:
        return False
    return bool(host) and host == base_host


def _robots_target(url: str) -> str:
    """The string robots.txt rules are matched against: path plus query (RFC 9309).
    Matching the path alone let ``Disallow: /*?`` be bypassed by /product?id=5."""
    p = urlsplit(url)
    return (p.path or "/") + ("?" + p.query if p.query else "")


def _body_looks_like_html(body: str) -> bool:
    head = (body or "")[:512].lstrip().lower()
    return head.startswith(("<!doctype html", "<html")) or "<head" in head or "<body" in head


def _content_type_is_html(content_type: str | None) -> bool:
    ct = (content_type or "").lower()
    return "text/html" in ct or "application/xhtml" in ct


# Unambiguous interstitial markers: these phrases only appear on a real
# bot-challenge page, so they trip the guard at any body size.
_CHALLENGE_STRONG = (
    "cf-challenge", "cf-browser-verification", "just a moment",
    "attention required", "checking your browser", "verify you are human",
    "enable javascript and cookies",
)
# Weak markers appear legitimately inside normal storefronts (a Salla/Zid store
# embeds reCAPTCHA on its newsletter and contact forms, so the substring
# "captcha" is present on a perfectly reachable 180 KB homepage). Treating those
# as a challenge made the engine report most real Salla stores as unreachable.
# A genuine challenge page is a small standalone interstitial, so weak markers
# only count on a small body and only when they remain outside script/style
# markup. This preserves real CAPTCHA-page detection without treating a normal
# reCAPTCHA loader URL as evidence that the page itself is a challenge.
_CHALLENGE_WEAK = ("captcha",)
_CHALLENGE_WEAK_MAX_BYTES = 30_000


def _looks_like_challenge(body: str) -> bool:
    b = (body or "").lower()
    if any(m in b for m in _CHALLENGE_STRONG):
        return True
    visible = re.sub(
        r"<(script|style)\b[^>]*>.*?</\1\s*>",
        " ",
        b,
        flags=re.I | re.S,
    )
    if len(b) <= _CHALLENGE_WEAK_MAX_BYTES and any(
        m in visible for m in _CHALLENGE_WEAK
    ):
        return True
    return False


def _product_urls_from_sitemap(sitemap_xml: str | None, base: str, limit: int = 10):
    if not sitemap_xml:
        return []
    base_netloc = urlparse(base).netloc
    out = []
    for u in re.findall(r"<loc>\s*(.*?)\s*</loc>", sitemap_xml, re.I | re.S):
        u = u.strip()
        if not u or not _same_host(base_netloc, u):
            continue
        if _PRODUCT_PATH_RE.search(urlparse(u).path):
            out.append(u)
    # dedupe, preserve order
    seen, res = set(), []
    for u in out:
        if u not in seen:
            seen.add(u)
            res.append(u)
    res.sort(key=_product_priority)   # id-bearing products first, text pages last
    return res[:limit]


def _is_sitemap_index(sitemap_xml: str | None) -> bool:
    """True when the document is a <sitemapindex> (a sitemap OF sitemaps)."""
    return bool(sitemap_xml) and "<sitemapindex" in sitemap_xml.lower()


def _sitemap_index_children(sitemap_xml: str | None, base: str, limit: int = 4):
    """Child sitemap URLs listed in a <sitemapindex>, same-host only.

    Salla and Zid both publish a sitemap index at /sitemap.xml whose children
    hold the actual product URLs. Without this the engine found zero product
    pages on a normal managed storefront.
    """
    if not _is_sitemap_index(sitemap_xml):
        return []
    base_netloc = urlparse(base).netloc
    seen, res = set(), []
    for u in re.findall(r"<loc>\s*(.*?)\s*</loc>", sitemap_xml, re.I | re.S):
        u = u.strip()
        if not u or not _same_host(base_netloc, u) or u in seen:
            continue
        # skip obvious non-product children (blog/pages) but keep generic ones
        if re.search(r"/(blog|news|article|page)s?[-_.]", urlparse(u).path, re.I):
            continue
        seen.add(u)
        res.append(u)
    return res[:limit]


def _product_urls_from_html(home_html: str, base: str, limit: int = 10):
    from bs4 import BeautifulSoup

    try:
        soup = BeautifulSoup(home_html or "", "lxml")
    except Exception:
        soup = BeautifulSoup(home_html or "", "html.parser")
    base_netloc = urlparse(base).netloc
    seen, res = set(), []
    for a in soup.find_all("a", href=True):
        full = urljoin(base, a["href"])
        if not _same_host(base_netloc, full):
            continue
        if _PRODUCT_PATH_RE.search(urlparse(full).path) and full not in seen:
            seen.add(full)
            res.append(full)
    res.sort(key=_product_priority)   # id-bearing products first, text pages last
    return res[:limit]


def _category_url_from_html(home_html: str, base: str):
    from bs4 import BeautifulSoup

    try:
        soup = BeautifulSoup(home_html or "", "lxml")
    except Exception:
        soup = BeautifulSoup(home_html or "", "html.parser")
    base_netloc = urlparse(base).netloc
    cat_re = re.compile(r"/(c|category|categories|collection|collections|dept)(/|-|\?|$)", re.I)
    for a in soup.find_all("a", href=True):
        full = urljoin(base, a["href"])
        if _same_host(base_netloc, full) and cat_re.search(urlparse(full).path):
            return full
    return None


# ------------------------------------------------------------------ live
def load_live(
    url: str,
    timeout: float = 15.0,
    max_product_probe: int = 6,
    consent_override: bool = False,
    contact: str = "audit@steadywrk.example",
    max_bytes: int = 3_000_000,
    total_budget: float = 90.0,
    delay: float = 1.0,
    resolver=None,
) -> Snapshot:
    """Live mode — for use on the operator's own machine against stores being
    audited with their engagement. Requires httpx.

    Raises UnsafeTargetError, before any request, when the target is not a public
    HTTPS host, and when the homepage redirect chain leaves public HTTPS space.
    When robots.txt disallows the homepage for our UA, returns a Snapshot with
    ``robots_blocked=True`` and an empty ``home_html``: callers must not score it."""
    start = time.monotonic()
    if not url.startswith("http"):
        url = "https://" + url
    url = validate_public_https_url(url, resolver=resolver)

    import httpx
    from .robots import RobotsTxt

    parsed = urlparse(url)
    base = f"{parsed.scheme}://{parsed.netloc}"
    ua = f"StoreGuard-Audit/0.3.0 (+AI-readiness audit; contact: {contact})"
    snap = Snapshot(base_url=base, mode="live", consent_override=consent_override)

    def budget_left() -> bool:
        return (time.monotonic() - start) < total_budget

    client_kwargs = live_client_kwargs(httpx, timeout=timeout, headers={"User-Agent": ua},
                                       resolver=resolver)
    with httpx.Client(**client_kwargs) as c:
        polite = {"n": 0}

        def fetch(u, expect="html", manual_redirects=False, robots_file=False):
            """Return (text|None, status, content_type). Applies politeness delay,
            body cap, content-type/soft-404 guards, and challenge detection."""
            if not budget_left():
                return None, None, None
            if polite["n"] > 0:
                time.sleep(delay)
            polite["n"] += 1
            try:
                r = safe_get(
                    c, u, resolver=resolver, stop_on_redirect=manual_redirects,
                    hop_delay=delay, max_bytes=max_bytes,
                    # A redirect is followed only within the audited authority and
                    # only where robots.txt allows; anything else stays unfollowed.
                    # robots.txt itself follows redirects per RFC 9309 §2.3.1.2 (every
                    # hop still SSRF-validated): its rules are what is being read.
                    may_follow=None if robots_file else (
                        lambda t: _authority(t) == _authority(base) and may_fetch(t)),
                )
            except UnsafeTargetError as exc:
                # A hop left public HTTPS space: it was never requested.
                snap.fetched[u] = {"status": "refused", "type": "", "final": u, "reason": str(exc)}
                return None, -1, None
            except ResponseLimitError as exc:
                snap.fetched[u] = {"status": -1, "type": "", "final": u,
                                   "reason": str(exc), "response_limit": True}
                return None, -1, None
            except Exception:
                snap.fetched[u] = {"status": -1, "type": "", "final": u}
                return None, -1, None
            ct = r.headers.get("content-type", "")
            content = r.content
            text = _decode_bytes(content, _sniff_charset(content, ct))
            snap.fetched[u] = {"status": r.status_code, "type": ct, "final": str(r.url)}
            if manual_redirects and r.status_code in _REDIRECT_STATUSES and r.headers.get("location"):
                # Stopped at a redirect: the caller checks robots before following it.
                snap.fetched[u]["redirect_to"] = urljoin(str(r.url), r.headers["location"])
            if r.status_code != 200:
                return None, r.status_code, ct
            # Only an HTML response can be a browser interstitial. A plain-text
            # robots.txt or an XML sitemap that merely mentions "captcha" (e.g.
            # `Disallow: /captcha/`) is data, not a challenge page.
            if (_content_type_is_html(ct) or _body_looks_like_html(text)) and _looks_like_challenge(text):
                snap.fetched[u]["challenge"] = True
                return None, r.status_code, ct
            return text, r.status_code, ct

        # ---- robots.txt FIRST: nothing else, not even the homepage, is requested
        # before we know what the target allows our UA to fetch.
        # (reject HTML soft-404 bodies; 5xx/unreachable = assume-disallow)
        def read_robots(b):
            rb_url = urljoin(b, "/robots.txt")
            rb_text, rb_status, rb_ct = fetch(rb_url, robots_file=True)
            snap.robots_status = None
            if rb_status is not None and 500 <= rb_status < 600:
                snap.robots_status = "5xx"
                snap.robots_txt = None
            elif rb_status is None or rb_status == -1 or snap.fetched.get(rb_url, {}).get("challenge"):
                # No answer at all (network error, refused redirect, bot challenge,
                # budget exhausted) is not "missing": RFC 9309 §2.3.1.4 treats an
                # unreachable robots.txt as complete disallow.
                snap.robots_status = "unreachable"
                snap.robots_txt = None
            elif rb_text and not (_content_type_is_html(rb_ct) or _body_looks_like_html(rb_text)):
                snap.robots_txt = rb_text
            else:
                snap.robots_txt = None  # missing or an SPA HTML shell served at /robots.txt
            return RobotsTxt.parse(snap.robots_txt or "")

        robots = read_robots(base)

        def may_fetch(u) -> bool:
            if consent_override:
                return True
            if snap.robots_status in ("5xx", "unreachable"):
                return False  # RFC 9309: assume disallow on 5xx / unreachable
            return robots.can_fetch("StoreGuard-Audit", _robots_target(u))

        def home_allowed(u) -> bool:
            # The homepage is governed exactly like every other path: an explicit
            # Disallow ends the audit, and so does an unreadable robots.txt
            # (RFC 9309 §2.3.1.4: 5xx/unreachable MUST be treated as complete
            # disallow). Only recorded operator consent overrides.
            return may_fetch(u)

        def skip_robots(u):
            reason = ("robots-unreadable" if snap.robots_status in ("5xx", "unreachable")
                      else "robots-disallow")
            snap.fetched[u] = {"status": "skipped", "type": "", "final": u, "reason": reason}

        # ---- homepage. Redirects are followed one hop at a time: each destination is
        # checked against robots.txt before it is requested, and a hop to another
        # authority first reads that authority's robots.txt.
        if not home_allowed(url):
            skip_robots(url)
            snap.robots_blocked = True
            return snap
        target = url
        for _hop in range(8):
            home_text, home_status, _ = fetch(target, manual_redirects=True)
            record = snap.fetched.get(target, {})
            if record.get("status") == "refused":
                raise UnsafeTargetError(record["reason"])
            next_url = record.get("redirect_to")
            if not next_url:
                break
            validate_public_https_url(next_url, resolver=resolver)
            if _authority(next_url) != _authority(target):
                np = urlparse(next_url)
                base = f"{np.scheme}://{np.netloc}"
                snap.base_url = base
                robots = read_robots(base)
            if not home_allowed(next_url):
                skip_robots(next_url)
                snap.robots_blocked = True
                return snap
            target = next_url
        else:
            raise UnsafeTargetError(f"too many homepage redirects from target: {url}")
        final = snap.fetched.get(target, {}).get("final") or target
        if urlparse(final).netloc and (_authority(final) != _authority(base) or not home_allowed(final)):
            # Every hop above was checked; this only guards the invariant.
            raise UnsafeTargetError(f"homepage landed outside the checked path: {final}")
        snap.home_html = home_text or ""

        # ---- sitemap.xml (reject HTML bodies)
        sitemap_url = urljoin(base, "/sitemap.xml")
        if may_fetch(sitemap_url):
            sm_text, _, sm_ct = fetch(sitemap_url)
            if sm_text and not (_content_type_is_html(sm_ct) or _body_looks_like_html(sm_text)):
                snap.sitemap_xml = sm_text
        else:
            skip_robots(sitemap_url)

        # ---- llms.txt (reject HTML bodies — SPA soft-200 would be a false positive)
        llms_url = urljoin(base, "/llms.txt")
        if may_fetch(llms_url):
            llm_text, _, llm_ct = fetch(llms_url)
            if llm_text and not (_content_type_is_html(llm_ct) or _body_looks_like_html(llm_text)):
                snap.llms_txt = llm_text
        else:
            skip_robots(llms_url)

        # ---- product page: sitemap-first discovery, then homepage links; same-host only
        # A sitemap INDEX lists child sitemaps, never products. Scanning it as a url set
        # classified Yoast/RankMath children such as /product-sitemap.xml as product
        # pages, which suppressed the descent below and spent a probe on an XML file.
        is_index = _is_sitemap_index(snap.sitemap_xml)
        candidates = (
            [] if is_index
            else _product_urls_from_sitemap(snap.sitemap_xml, base, limit=max_product_probe)
        )

        # /sitemap.xml is frequently a sitemap INDEX (Salla, Zid, Shopify). Descend
        # one level into its children to reach the real product URLs.
        if is_index:
            for child in _sitemap_index_children(snap.sitemap_xml, base):
                # Scan every child before choosing: the first child is typically the
                # "pages" sitemap, and stopping there picked an About-us page as the
                # product page. Stop early only once a true id-bearing product URL
                # is in hand.
                if not budget_left():
                    break
                if any(_product_priority(u) == 0 for u in candidates):
                    break
                if not may_fetch(child):
                    continue
                ch_text, _, ch_ct = fetch(child)
                if not ch_text or _content_type_is_html(ch_ct):
                    continue
                for u in _product_urls_from_sitemap(ch_text, base, limit=max_product_probe):
                    if u not in candidates:
                        candidates.append(u)

        if snap.home_html:
            for u in _product_urls_from_html(snap.home_html, base, limit=max_product_probe):
                if u not in candidates:
                    candidates.append(u)
        # Rank across ALL sources: an id-bearing product linked from the homepage
        # must beat a sitemap `/p/<text-slug>` page (stable, so order within a
        # priority is kept).
        candidates.sort(key=_product_priority)
        probed = 0
        for u in candidates:
            if probed >= max_product_probe or not budget_left():
                break
            if not may_fetch(u):
                snap.fetched[u] = {"status": "skipped", "type": "", "final": u, "reason": "robots-disallow"}
                continue
            html, status, ct = fetch(u)
            probed += 1
            if html and _content_type_is_html(ct):
                snap.product_html = html
                break

        # ---- one collection/category page (used by navigation)
        if snap.home_html and budget_left():
            cat = _category_url_from_html(snap.home_html, base)
            if cat and may_fetch(cat):
                html, _, ct = fetch(cat)
                if html and _content_type_is_html(ct):
                    snap.collection_html = html

    return snap
