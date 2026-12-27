# -*- coding: utf-8 -*-
"""Store Guard hardening tests — runnable with `python3 tests.py` (plain asserts,
no pytest). Each test targets a specific adversarial fixture or hardened behaviour
through v0.3. A non-zero exit code means at least one test failed.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import socket
import sys
import tempfile
import time
import types
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from storeguard import checks, crawler, receipt
from storeguard.checks import (
    _extract_offer,
    _img_is_lazy,
    _img_is_modern,
    _offer_price,
    _parse_jsonld,
    _payment_signals,
    _select_product_block,
    _soup,
    _types,
    detect_platform,
    run_all,
)
from storeguard.crawler import (
    Snapshot,
    _body_looks_like_html,
    _content_type_is_html,
    _decode_bytes,
    _is_sitemap_index,
    _looks_like_challenge,
    _product_priority,
    _product_urls_from_html,
    _product_urls_from_sitemap,
    _same_host,
    _sitemap_index_children,
    load_live,
    load_offline,
)
from storeguard.report import render
from storeguard.robots import RobotsTxt
from storeguard.rubric import ANSWER_ENGINES, ar_count, total_score

FIX = os.path.join(HERE, "fixtures")


class _StreamFixture:
    """Expose existing in-memory HTTP fixtures through the streaming interface."""
    @contextlib.contextmanager
    def stream(self, method, url, **kwargs):
        assert method == "GET"
        assert kwargs.pop("headers")["Accept-Encoding"] == "identity"
        response = self.get(url, **kwargs)
        response.iter_raw = lambda: iter([getattr(response, "content", b"")])
        yield response
HARD = os.path.join(FIX, "hardening")
REG = os.path.join(FIX, "regression")
SALLA_REG = os.path.join(REG, "salla")


def _read(path):
    with open(path, encoding="utf-8") as fh:   # keeps a BOM as U+FEFF
        return fh.read()


def _snap(**kw):
    s = Snapshot(**kw)
    s.platform = detect_platform(s)
    return s


# ============================================================ robots parser (4,27,28)
def test_robots_grouped_user_agents():
    r = RobotsTxt.parse(_read(os.path.join(HARD, "robots_grouped.txt")))
    # Grouped UA lines: BOTH agents inherit the shared Disallow: / (v0.1 assigned
    # the rule to only the last agent, falsely reporting GPTBot as allowed).
    assert r.can_fetch("GPTBot", "/") is False, "grouped GPTBot must be blocked"
    assert r.can_fetch("ClaudeBot", "/") is False, "grouped ClaudeBot must be blocked"
    assert r.can_fetch("PerplexityBot", "/") is True, "PerplexityBot explicitly allowed"
    assert r.can_fetch("OAI-SearchBot", "/") is True, "unlisted bot falls to * (allowed)"


def test_robots_bom():
    r = RobotsTxt.parse(_read(os.path.join(HARD, "robots_bom.txt")))
    # A leading U+FEFF must not break the first record (v0.1: BOM → everything allowed).
    assert r.can_fetch("GPTBot", "/") is False, "BOM-prefixed GPTBot rule must apply"
    assert r.can_fetch("ClaudeBot", "/") is True


def test_robots_comments_and_star():
    r = RobotsTxt.parse(_read(os.path.join(HARD, "robots_comments_star.txt")))
    # Inline comments stripped; Disallow: /* treated as Disallow: /.
    assert r.can_fetch("GPTBot", "/") is False, "Disallow: /* must block '/'"
    # Allow:/ + Disallow:/ tie → Allow wins (RFC 9309).
    assert r.can_fetch("ClaudeBot", "/") is True, "Allow/Disallow tie must resolve to Allow"
    # '*' group: root allowed, /cart disallowed (partial restriction).
    assert r.can_fetch("Amazonbot", "/") is True
    assert r.can_fetch("Amazonbot", "/cart") is False
    assert r.has_path_restrictions("*") is True


def test_robots_tie_and_star_equivalence_inline():
    r = RobotsTxt.parse("User-agent: *\nAllow: /\nDisallow: /\n")
    assert r.can_fetch("x", "/") is True, "tie must resolve to Allow"
    r2 = RobotsTxt.parse("User-agent: *\nDisallow: /*\n")
    assert r2.can_fetch("x", "/") is False, "/* equivalent to /"
    r3 = RobotsTxt.parse("User-agent: *\nDisallow: /cart\n")
    assert r3.can_fetch("x", "/") is True, "path-specific disallow leaves / allowed"
    assert r3.can_fetch("x", "/cart") is False


def test_robots_crash_paths():
    # None of these malformed inputs may raise (v0.1 IndexError on trailing UA).
    for bad in [None, "", "User-agent: ", "User-agent:\nDisallow: /", "Disallow: /\n", "﻿\n\n#only comment\n"]:
        r = RobotsTxt.parse(bad)
        assert isinstance(r.can_fetch("GPTBot", "/"), bool)
    assert RobotsTxt.parse("User-agent: ").sitemaps == []


def test_robots_duplicate_group_merge():
    txt = "User-agent: GPTBot\nDisallow: /a\n\nUser-agent: GPTBot\nDisallow: /b\n\nUser-agent: *\nAllow: /\n"
    r = RobotsTxt.parse(txt)
    assert r.can_fetch("GPTBot", "/a") is False
    assert r.can_fetch("GPTBot", "/b") is False, "duplicate groups must merge, not last-win"
    assert r.can_fetch("GPTBot", "/") is True


# ============================================================ product selection (3,15)
def test_productgroup_prefers_real_product():
    snap = _snap(product_html=_read(os.path.join(HARD, "productgroup", "product.html")))
    blocks = _parse_jsonld(_soup(snap.product_html))[0]
    prod = _select_product_block(blocks)
    assert prod is not None and "Product" in _types([prod]), "must pick the real Product"
    assert "ProductGroup" not in _types([prod]), "must not pick ProductGroup"
    assert prod.get("sku") == "TS-RED-M", "must pick the offers-bearing Product variant"
    f = checks.check_product_schema(snap)
    assert f.score >= 2, f"ProductGroup+Product page must score well, got {f.score}"
    ar = checks.check_agent_ready(snap)
    assert ar.score >= 2 and any("سعر" in e[1] for e in ar.evidence)


def test_aggregateoffer_lowprice_and_charset_type():
    snap = _snap(product_html=_read(os.path.join(HARD, "aggregateoffer", "product.html")))
    # type="application/ld+json; charset=utf-8" must still be parsed.
    blocks, errors = _parse_jsonld(_soup(snap.product_html))
    assert errors == 0 and blocks, "charset-suffixed ld+json type must be parsed"
    prod = _select_product_block(blocks)
    offer = _extract_offer(prod.get("offers"))
    assert _offer_price(offer) == "120.00", "AggregateOffer lowPrice must be read as price"
    f = checks.check_product_schema(snap)
    assert f.score >= 2, f"AggregateOffer page should score, got {f.score}"
    assert any("AggregateOffer" in e[1] for e in f.evidence)


def test_string_offers_guard():
    assert _extract_offer("350 SAR") == {}
    assert _offer_price("350 SAR") is None
    assert _extract_offer([{"@type": "Offer", "price": "9"}]).get("price") == "9"
    assert _extract_offer([]) == {}


# ============================================================ malformed JSON-LD (14)
def test_malformed_jsonld_reported_as_broken():
    snap = _snap(product_html=_read(os.path.join(HARD, "malformed_jsonld", "product.html")))
    blocks, errors = _parse_jsonld(_soup(snap.product_html))
    assert errors >= 1, "unescaped Arabic quotes must count as a parse error"
    f = checks.check_product_schema(snap)
    assert f.score == 0
    assert any("معطوبة" in e[1] for e in f.evidence), "must say broken, not 'no data'"


def test_graph_wrapper_not_double_counted():
    html = ('<script type="application/ld+json">{"@context":"x","@graph":'
            '[{"@type":"Organization","name":"A"},{"@type":"WebSite","name":"B"}]}</script>')
    blocks, _ = _parse_jsonld(_soup(html))
    assert len(blocks) == 2, "bare @graph container must not be re-appended"
    types = _types(blocks)
    assert types == {"Organization", "WebSite"}


# ============================================================ XSS escaping (report)
def test_xss_escaping_in_report():
    d = os.path.join(HARD, "xss_store")
    snap = load_offline(d)
    findings = run_all(snap)
    out = render(snap, findings, store_label="<script>alert('label')</script>")
    for payload in ["<script>alert('xss-lang')", "<script>alert('xss-dir')",
                    "<script>alert('label')", "onerror=\"alert"]:
        assert payload not in out, f"unescaped payload leaked: {payload}"
    assert "&lt;script&gt;" in out, "attacker markup must appear escaped"


# ============================================================ encoding (17)
def test_cp1256_decoding():
    d = os.path.join(HARD, "cp1256_store")
    raw = open(os.path.join(d, "index.html"), "rb").read()
    try:
        raw.decode("utf-8")
        assert False, "fixture should not be valid utf-8"
    except UnicodeDecodeError:
        pass
    snap = load_offline(d)
    assert "العطور" in snap.home_html or "التراث" in snap.home_html, "cp1256 Arabic must decode"
    f = checks.check_arabic_quality(snap)
    assert f.score >= 2, "decoded Arabic page should score on arabic_quality"


def test_decode_bytes_helper():
    assert _decode_bytes("مرحبا".encode("utf-8")) == "مرحبا"
    assert _decode_bytes("مرحبا".encode("cp1256")) == "مرحبا"
    assert _decode_bytes(b"\xff\xfe\x00bad") is not None  # never raises


# ============================================================ platform (10) + Salla-sim
def test_salla_platform_detection_and_renormalisation():
    snap = load_offline(os.path.join(HARD, "salla_sim"))
    findings = run_all(snap)
    assert snap.platform == "سلة", f"expected Salla, got {snap.platform}"
    scores = {k: f.score for k, f in findings.items()}
    exclude = {"llms_txt"}
    t_excl = total_score(scores, exclude)
    t_plain = total_score(scores)
    # llms.txt is absent → excluding it and renormalising must not lower the score;
    # since llms scored 0, exclusion strictly helps.
    assert t_excl > t_plain, f"renormalisation should raise score ({t_excl} vs {t_plain})"
    assert findings["llms_txt"].score == 0
    assert any("مُستثنى" in e[1] for e in findings["llms_txt"].evidence)
    # A well-built Salla store must not be capped by platform-managed items.
    assert t_excl >= 90, f"Salla-sim should score fairly, got {t_excl}"


def test_platform_detection_host_boundary():
    # Self-hosted stores whose domain merely ends in the platform's letters.
    for base in ("https://mazid.sa", "https://yazid.sa", "https://abuzid.example", "https://asalla.sa"):
        s = _snap(base_url=base, home_html=f'<link rel="canonical" href="{base}/">')
        assert s.platform is None, f"{base} misdetected as {s.platform}"
    assert _snap(base_url="https://shop.example",
                 home_html="<footer>info@abuzid.example</footer>").platform is None
    assert _snap(base_url="https://shop.example",
                 home_html="<p>unlike salla.sa we ship fast</p>").platform is None
    # Real platform signals: CDN hosts (incl. JSON-escaped), store subdomains, tokens.
    assert _snap(base_url="https://asayel.sa",
                 home_html='<script src="//cdn.salla.sa/twilight/app.js"></script>').platform == "سلة"
    assert _snap(base_url="https://shop.zid.store").platform == "زد"
    assert _snap(base_url="https://shop.example",
                 home_html='{"img":"https:\\/\\/media.zid.store\\/a.jpg"}').platform == "زد"
    assert _snap(base_url="https://shop.example",
                 home_html="<script>window.zidApi = {};</script>").platform == "زد"


def test_salla_lazy_and_webp_detection():
    snap = load_offline(os.path.join(HARD, "salla_sim"))
    soup = _soup(snap.home_html)
    imgs = soup.find_all("img")
    lazy = [i for i in imgs if _img_is_lazy(i)]
    modern = [i for i in imgs if _img_is_modern(i)]
    assert len(lazy) == len(imgs) and len(imgs) >= 3, "data-src/lazyload must count as lazy"
    assert len(modern) == len(imgs), "format=webp query + <picture> webp must count as modern"
    f = checks.check_performance(snap)
    assert f.score >= 2


def test_salla_report_shows_platform_note():
    snap = load_offline(os.path.join(HARD, "salla_sim"))
    findings = run_all(snap)
    out = render(snap, findings, exclude={"llms_txt"})
    assert "مُدار من المنصة" in out
    assert "مُستثنى" in out


# ============================================================ image helpers (6,7)
def test_image_detection_variants():
    lazy_html = '<img data-src="/a.jpg" class="lazyload" alt="x">'
    assert _img_is_lazy(_soup(lazy_html).find("img")) is True
    q_html = '<img src="/a.jpg?format=webp" alt="x">'
    assert _img_is_modern(_soup(q_html).find("img")) is True
    pic_html = '<picture><source type="image/webp" srcset="/a.webp"><img src="/a.jpg" alt="x"></picture>'
    assert _img_is_modern(_soup(pic_html).find("img")) is True
    plain = '<img src="/a.jpg" alt="x">'
    assert _img_is_modern(_soup(plain).find("img")) is False
    assert _img_is_lazy(_soup(plain).find("img")) is False


# ============================================================ payments (16)
def test_payment_signal_context():
    assert len(_payment_signals("منتج أصلي مع ضمان مدى الحياة")) == 0, "'مدى الحياة' is not payment"
    assert len(_payment_signals("الدفع عبر مدى وApple Pay وتمارا")) >= 1
    assert len(_payment_signals("الدفع عند الاستلام متاح")) >= 1
    assert len(_payment_signals("ندعم STC Pay")) >= 1


# ============================================================ bots tiering (11)
def test_answer_engine_scoring_vs_training_only():
    # Blocking ONLY training-only crawlers must not lower the score.
    training_block = "User-agent: *\nAllow: /\n\nUser-agent: Google-Extended\nDisallow: /\n\nUser-agent: CCBot\nDisallow: /\n\nSitemap: https://x/s.xml\n"
    snap = _snap(robots_txt=training_block)
    f = checks.check_ai_access(snap)
    assert f.score == 3, f"training-only blocks must not hurt score, got {f.score}"
    # Blocking the big answer engines must hurt.
    ae_block = "User-agent: *\nAllow: /\n\nUser-agent: GPTBot\nDisallow: /\n\nUser-agent: ClaudeBot\nDisallow: /\n\nUser-agent: PerplexityBot\nDisallow: /\n"
    snap2 = _snap(robots_txt=ae_block)
    f2 = checks.check_ai_access(snap2)
    assert f2.score <= 1, f"blocking GPT/Claude/Perplexity must score low, got {f2.score}"


def test_zawahif_renamed_to_crawlers():
    snap = _snap(robots_txt=None)
    f = checks.check_ai_access(snap)
    joined = " ".join(e[1] for e in f.evidence) + " ".join(fx["title_ar"] for fx in f.fixes)
    assert "زواحف" not in joined, "must use 'برامج زحف', not 'زواحف'"
    assert "برامج الزحف" in joined or "برامج زحف" in joined


# ============================================================ crawler helpers (8,9,39)
def test_same_host_filter():
    assert _same_host("shop.example.com", "https://shop.example.com/p/1") is True
    assert _same_host("shop.example.com", "https://instagram.com/p/abc") is False, "cross-domain /p/ must be rejected"
    assert _same_host("shop.example.com", "/products/1") is True, "relative stays same-host"
    # userinfo must not pass for the host: the netloc before ':' is not the hostname
    assert _same_host("shop.example.com", "https://shop.example.com:x@evil.example/p1234567") is False
    assert _same_host("shop.example.com", "https://u@shop.example.com/p/1") is False
    assert _same_host("shop.example.com", "https://SHOP.example.com/p/1") is True
    assert _product_urls_from_sitemap(
        "<loc>https://shop.example.com:x@evil.example/p1234567</loc>", "https://shop.example.com") == []


def test_userinfo_sitemap_url_is_never_a_candidate():
    product_url = "https://shop.sa/ar/some-product/p12345"
    evil = "https://shop.sa:x@evil.example/p1234567"
    sitemap = f"<urlset><url><loc>{evil}</loc></url><url><loc>{product_url}</loc></url></urlset>"
    responses = {
        "https://shop.sa": (200, "text/html; charset=utf-8", "<html><body>home</body></html>"),
        "https://shop.sa/robots.txt": (200, "text/plain", "User-agent: *\nAllow: /\n"),
        "https://shop.sa/sitemap.xml": (200, "application/xml", sitemap),
        product_url: (200, "text/html; charset=utf-8", _read(os.path.join(SALLA_REG, "product.html"))),
    }
    with _fake_network(responses) as calls:
        snap = load_live("https://shop.sa", delay=0, total_budget=10, max_product_probe=1)
    assert not any("evil.example" in u for u in calls), f"off-host URL requested: {calls}"
    assert evil not in snap.fetched, "userinfo URL must not even take a probe slot"
    assert snap.product_html == _read(os.path.join(SALLA_REG, "product.html"))


def test_product_discovery_helpers():
    sm = "<urlset><url><loc>https://shop.sa/products/1</loc></url><url><loc>https://shop.sa/about</loc></url><url><loc>https://other.com/products/9</loc></url></urlset>"
    urls = _product_urls_from_sitemap(sm, "https://shop.sa")
    assert urls == ["https://shop.sa/products/1"], f"sitemap-first same-host product discovery failed: {urls}"
    home = '<a href="/product/5">x</a><a href="https://instagram.com/p/z">ig</a><a href="/about">a</a>'
    hu = _product_urls_from_html(home, "https://shop.sa")
    assert hu == ["https://shop.sa/product/5"], f"html discovery must be same-host only: {hu}"


def test_content_type_and_challenge_guards():
    assert _content_type_is_html("text/html; charset=utf-8") is True
    assert _content_type_is_html("text/plain") is False
    assert _body_looks_like_html("<!DOCTYPE html><html>...") is True
    assert _body_looks_like_html("User-agent: *\nDisallow:") is False
    assert _looks_like_challenge("Just a moment... checking your browser") is True


# ============================================================ Salla v0.3 regressions
def test_salla_captcha_script_is_not_a_challenge():
    home = _read(os.path.join(SALLA_REG, "homepage-recaptcha.html"))
    assert "captcha" in home.lower(), "fixture must carry the original trigger substring"
    assert _looks_like_challenge(home) is False
    assert _looks_like_challenge("<html><body>captcha</body></html>") is True


def test_salla_product_url_classification_fixture():
    cases = json.load(open(os.path.join(SALLA_REG, "url-cases.json"), encoding="utf-8"))
    assert _product_priority(cases["product"]) == 0
    assert _product_priority(cases["informational"]) == 3
    urls = _product_urls_from_sitemap(
        _read(os.path.join(SALLA_REG, "products-sitemap.xml")),
        "https://shop.sa",
    )
    assert urls[0] == cases["product"], f"Salla p<digits> product must rank first: {urls}"


def test_salla_sitemap_index_traversal_fixture():
    index = _read(os.path.join(SALLA_REG, "sitemap-index.xml"))
    general = _read(os.path.join(SALLA_REG, "general-sitemap.xml"))
    products = _read(os.path.join(SALLA_REG, "products-sitemap.xml"))
    home = _read(os.path.join(SALLA_REG, "homepage-recaptcha.html"))
    product = _read(os.path.join(SALLA_REG, "product.html"))

    assert _is_sitemap_index(index) is True
    children = _sitemap_index_children(index, "https://shop.sa")
    assert children == [
        "https://shop.sa/sitemaps/general.xml",
        "https://shop.sa/sitemaps/products.xml",
    ]

    responses = {
        "https://shop.sa": (200, "text/html; charset=utf-8", home),
        "https://shop.sa/robots.txt": (200, "text/plain", "User-agent: *\nAllow: /\n"),
        "https://shop.sa/sitemap.xml": (200, "application/xml", index),
        "https://shop.sa/llms.txt": (404, "text/plain", ""),
        "https://shop.sa/sitemaps/general.xml": (200, "application/xml", general),
        "https://shop.sa/sitemaps/products.xml": (200, "application/xml", products),
        "https://shop.sa/ar/some-product/p12345": (
            200,
            "text/html; charset=utf-8",
            product,
        ),
    }

    class FakeResponse:
        def __init__(self, url, status, content_type, body):
            self.url = url
            self.status_code = status
            self.headers = {"content-type": content_type}
            self.content = body.encode("utf-8")

    class FakeClient(_StreamFixture):
        def __init__(self, **_kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def get(self, url, **_kwargs):
            status, content_type, body = responses.get(
                str(url), (404, "text/plain", "")
            )
            return FakeResponse(str(url), status, content_type, body)

    original_httpx = sys.modules.get("httpx")
    sys.modules["httpx"] = types.SimpleNamespace(Client=FakeClient)
    try:
        snap = load_live("https://shop.sa", delay=0, total_budget=10,
                         resolver=_public_resolver)
    finally:
        if original_httpx is None:
            del sys.modules["httpx"]
        else:
            sys.modules["httpx"] = original_httpx

    product_url = "https://shop.sa/ar/some-product/p12345"
    assert snap.home_html == home, "reCAPTCHA script must not make homepage unreachable"
    assert snap.product_html == product, "sitemap index must lead to the product page"
    assert product_url in snap.fetched
    assert "https://shop.sa/p/about-us" not in snap.fetched


# ============================================================ live-mode harness (no network)
def _public_resolver(host, port, type=None):
    """Deterministic DNS stand-in: every hostname resolves to one public IP."""
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]


@contextlib.contextmanager
def _fake_network(responses):
    """Serve ``responses`` through a fake ``httpx``; never touches the network.

    ``responses`` maps URL -> (status, content_type, body[, location]) or an
    Exception instance to raise. The fake follows redirects exactly when httpx
    would (client or per-request ``follow_redirects``). DNS is answered by
    ``_public_resolver`` and politeness sleeps are skipped. Yields the list of
    URLs requested, in order.
    """
    from urllib.parse import urljoin

    calls = []

    class FakeResponse:
        def __init__(self, url, status, content_type, body, location=None):
            self.url = url
            self.status_code = status
            self.headers = {"content-type": content_type}
            if location:
                self.headers["location"] = location
            self.content = body.encode("utf-8")

    class FakeClient(_StreamFixture):
        def __init__(self, follow_redirects=False, **_kwargs):
            self.follow = follow_redirects

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def get(self, url, follow_redirects=None):
            follow = self.follow if follow_redirects is None else follow_redirects
            url = str(url)
            for _ in range(10):
                calls.append(url)
                entry = responses.get(url, (404, "text/plain", ""))
                if isinstance(entry, Exception):
                    raise entry
                r = FakeResponse(url, *entry)
                if not (follow and r.status_code in (301, 302, 303, 307, 308)
                        and "location" in r.headers):
                    return r
                url = urljoin(url, r.headers["location"])
            return r

    saved = (sys.modules.get("httpx"), socket.getaddrinfo, time.sleep)
    sys.modules["httpx"] = types.SimpleNamespace(Client=FakeClient)
    socket.getaddrinfo = _public_resolver
    time.sleep = lambda _seconds: None
    try:
        yield calls
    finally:
        if saved[0] is None:
            del sys.modules["httpx"]
        else:
            sys.modules["httpx"] = saved[0]
        socket.getaddrinfo, time.sleep = saved[1], saved[2]


def test_sitemap_index_with_product_named_child_still_descends():
    """A Yoast/RankMath index lists /product-sitemap.xml. That child is a sitemap, not a
    product page: the index must be descended, never probed as a product."""
    index = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        "<sitemap><loc>https://shop.sa/page-sitemap.xml</loc></sitemap>"
        "<sitemap><loc>https://shop.sa/product-sitemap.xml</loc></sitemap>"
        "</sitemapindex>"
    )
    pages = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        "<url><loc>https://shop.sa/about-us/</loc></url></urlset>"
    )
    products = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        "<url><loc>https://shop.sa/product/oud-royal/</loc></url></urlset>"
    )
    home = _read(os.path.join(SALLA_REG, "homepage-recaptcha.html"))
    product = _read(os.path.join(SALLA_REG, "product.html"))
    responses = {
        "https://shop.sa": (200, "text/html; charset=utf-8", home),
        "https://shop.sa/robots.txt": (200, "text/plain", "User-agent: *\nAllow: /\n"),
        "https://shop.sa/sitemap.xml": (200, "application/xml", index),
        "https://shop.sa/llms.txt": (404, "text/plain", ""),
        "https://shop.sa/page-sitemap.xml": (200, "application/xml", pages),
        "https://shop.sa/product-sitemap.xml": (200, "application/xml", products),
        "https://shop.sa/product/oud-royal/": (200, "text/html; charset=utf-8", product),
    }

    class FakeResponse:
        def __init__(self, url, status, content_type, body):
            self.url = url
            self.status_code = status
            self.headers = {"content-type": content_type}
            self.content = body.encode("utf-8")

    class FakeClient(_StreamFixture):
        def __init__(self, **_kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def get(self, url, **_kwargs):
            status, content_type, body = responses.get(str(url), (404, "text/plain", ""))
            return FakeResponse(str(url), status, content_type, body)

    original_httpx = sys.modules.get("httpx")
    sys.modules["httpx"] = types.SimpleNamespace(Client=FakeClient)
    try:
        snap = load_live("https://shop.sa", delay=0, total_budget=10,
                         resolver=_public_resolver)
    finally:
        if original_httpx is None:
            del sys.modules["httpx"]
        else:
            sys.modules["httpx"] = original_httpx

    assert snap.product_html == product, "index descent must reach /product/oud-royal/"
    assert "https://shop.sa/product-sitemap.xml" in snap.fetched
    assert "https://shop.sa/product/oud-royal/" in snap.fetched


def test_factory_rejects_negative_or_nan_delay_before_crawling():
    af = _load_factory()
    calls = []
    af.load_live = lambda *a, **k: calls.append(k) or (_ for _ in ()).throw(AssertionError("crawled"))
    with tempfile.TemporaryDirectory() as out:
        for bad in ("-1", "nan", "inf", "1e309", "1e20", "61"):
            rc = af.main(["https://shop.sa", "--delay", bad, "--no-pdf", "--outdir", out])
            assert rc == 4, f"--delay {bad} must exit 4, got {rc}"
    assert calls == [], "a bad --delay must be rejected before any crawl"


def test_factory_passes_delay_to_live_crawl():
    af = _load_factory()
    seen = {}

    def fake_load_live(*_a, **k):
        seen.update(k)
        raise af.UnsafeTargetError("stop after recording kwargs")

    af.load_live = fake_load_live
    with tempfile.TemporaryDirectory() as out:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc = af.main(["https://shop.sa", "--delay", "5", "--no-pdf", "--outdir", out])
    assert rc == 4
    assert seen.get("delay") == 5.0, f"--delay must reach load_live, saw {seen}"


def _salla_home_linking_product():
    home = _read(os.path.join(SALLA_REG, "homepage-recaptcha.html"))
    return home.replace("</main>", '<a href="/ar/some-product/p12345">منتج</a></main>')


def _load_factory():
    import importlib.util

    path = os.path.join(os.path.dirname(HERE), "pipeline", "audit_factory.py")
    spec = importlib.util.spec_from_file_location("audit_factory", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ============================================================ SSRF guard (live mode)
def test_ssrf_validate_refuses_non_public_targets():
    for bad in ["http://169.254.169.254/latest/meta-data/", "http://127.0.0.1:6379",
                "https://127.0.0.1/", "https://10.0.0.5:8080", "https://169.254.169.254",
                "https://[::1]/", "https://localhost/", "https://0.0.0.0/",
                "http://shop.sa", "https://user:pw@shop.sa/"]:
        try:
            crawler.validate_public_https_url(bad, resolver=_public_resolver)
        except crawler.UnsafeTargetError:
            continue
        raise AssertionError(f"unsafe target accepted: {bad}")

    def private(host, port, type=None):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.7", port))]

    def mixed(host, port, type=None):
        return _public_resolver(host, port) + private(host, port)

    for res in (private, mixed):
        try:
            crawler.validate_public_https_url("https://shop.sa", resolver=res)
        except crawler.UnsafeTargetError:
            continue
        raise AssertionError(f"host resolving via {res.__name__} accepted")
    ok = crawler.validate_public_https_url("https://shop.sa", resolver=_public_resolver)
    assert ok == "https://shop.sa"


def test_ssrf_live_crawl_refuses_private_target_before_any_request():
    with _fake_network({}) as calls:
        for target in ("http://169.254.169.254", "https://127.0.0.1:8080", "10.0.0.5"):
            try:
                load_live(target, delay=0, total_budget=10)
            except crawler.UnsafeTargetError:
                continue
            raise AssertionError(f"private live target accepted: {target}")
    assert calls == [], f"requests issued to a refused target: {calls}"


def test_ssrf_homepage_redirect_to_private_host_is_refused():
    responses = {"https://shop.sa": (302, "text/html", "",
                                     "https://169.254.169.254/latest/meta-data/")}
    with _fake_network(responses) as calls:
        try:
            load_live("https://shop.sa", delay=0, total_budget=10)
            raised = False
        except crawler.UnsafeTargetError:
            raised = True
    assert raised, "redirect into link-local space must abort the live crawl"
    assert not any("169.254" in u for u in calls), f"metadata IP was requested: {calls}"


def test_ssrf_connection_is_pinned_to_the_validated_answer():
    """DNS rebinding: the name validates as public, then resolves to a private
    address when the client connects. The pinned backend re-resolves AND validates
    at connect time, so the private answer is refused before any socket opens."""
    import httpcore
    import httpx as real_httpx

    answers = []

    def rebinding(host, port, type=None):
        answers.append(host)
        ip = "93.184.216.34" if len(answers) == 1 else "169.254.169.254"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]

    class Inner:
        def __init__(self):
            self.calls = []

        def connect_tcp(self, host, port, **_kwargs):
            self.calls.append((host, port))
            raise OSError("test backend never opens sockets")

        def sleep(self, _seconds):
            pass

    inner = Inner()
    backend = crawler._PinnedNetworkBackend(inner, resolver=rebinding)
    try:
        backend.connect_tcp("shop.sa", 443)
    except OSError as exc:
        assert "never opens sockets" in str(exc), "public answer must reach the inner backend"
    assert inner.calls == [("93.184.216.34", 443)], f"must connect to the validated IP: {inner.calls}"
    try:
        backend.connect_tcp("shop.sa", 443)
        raise AssertionError("rebinding to link-local was not refused")
    except httpcore.ConnectError as exc:
        assert "non-public" in str(exc)
    assert inner.calls == [("93.184.216.34", 443)], "no connection attempt to the private answer"
    # httpcore < 1.0 passed hosts as bytes: they must be decoded, never resolved as "b'...'".
    answers.clear()
    try:
        backend.connect_tcp(b"shop.sa", 443)
    except OSError:
        pass
    assert answers == ["shop.sa"], answers
    assert inner.calls[-1] == ("93.184.216.34", 443)

    # An httpcore too old for the pin fails closed instead of crawling unpinned.
    real_version = httpcore.__version__
    httpcore.__version__ = "0.18.0"
    try:
        crawler._pinned_transport(real_httpx)
        raise AssertionError("old httpcore accepted")
    except crawler.UnsafeTargetError as exc:
        assert "httpcore>=1.0" in str(exc)
    finally:
        httpcore.__version__ = real_version

    # Wired through the real httpx client: validation passes, the connect is refused.
    answers.clear()
    transport = crawler._pinned_transport(real_httpx, resolver=rebinding)
    assert isinstance(transport._pool._network_backend, crawler._PinnedNetworkBackend)
    with real_httpx.Client(transport=transport, follow_redirects=False) as client:
        try:
            crawler.safe_get(client, "https://shop.sa/", resolver=rebinding)
            raise AssertionError("request to a rebinding host was not refused")
        except real_httpx.ConnectError as exc:
            assert "non-public" in str(exc)
    assert len(answers) == 2, f"validate once, re-validate at connect: {answers}"

    # load_live builds exactly this client: pinned transport, env proxies ignored.
    seen = {}

    class RecordingClient(real_httpx.Client):
        def __init__(self, **kwargs):
            seen.update(kwargs)
            raise crawler.UnsafeTargetError("stop after recording client kwargs")

    fake = types.ModuleType("httpx")
    fake.__dict__.update({k: getattr(real_httpx, k) for k in ("HTTPTransport", "ConnectError")})
    fake.Client = RecordingClient
    saved = sys.modules.get("httpx")
    sys.modules["httpx"] = fake
    try:
        try:
            load_live("https://shop.sa", delay=0, total_budget=10, resolver=_public_resolver)
        except crawler.UnsafeTargetError:
            pass
    finally:
        sys.modules["httpx"] = saved
    assert isinstance(seen["transport"]._pool._network_backend, crawler._PinnedNetworkBackend)
    assert seen["trust_env"] is False

    # The factory's supplemental agent probes use the same pinned, proxy-free client.
    af = _load_factory()
    seen.clear()
    sys.modules["httpx"] = fake
    try:
        try:
            af.run_agent_probes("https://shop.sa", "User-agent: *\nAllow: /\n", delay=0,
                                resolver=_public_resolver)
        except crawler.UnsafeTargetError:
            pass
    finally:
        sys.modules["httpx"] = saved
    assert isinstance(seen["transport"]._pool._network_backend, crawler._PinnedNetworkBackend)
    assert seen["trust_env"] is False


def test_ssrf_safe_get_validates_every_hop():
    class Response:
        status_code = 302
        url = "https://shop.example/start"
        headers = {"location": "https://127.0.0.1/private"}

    class Client(_StreamFixture):
        def __init__(self):
            self.calls = []

        def get(self, url, follow_redirects=False):
            self.calls.append((url, follow_redirects))
            return Response()

    client = Client()
    try:
        crawler.safe_get(client, "https://shop.example/start", resolver=_public_resolver)
        raised = False
    except crawler.UnsafeTargetError:
        raised = True
    assert raised
    assert client.calls == [("https://shop.example/start", False)]


def test_ssrf_subresource_redirect_refused_and_robots_unreachable():
    product_url = "https://shop.sa/ar/some-product/p12345"
    responses = {
        "https://shop.sa": (200, "text/html; charset=utf-8", _salla_home_linking_product()),
        "https://shop.sa/robots.txt": (302, "text/plain", "", "https://127.0.0.1/robots.txt"),
        product_url: (200, "text/html; charset=utf-8", _read(os.path.join(SALLA_REG, "product.html"))),
    }
    with _fake_network(responses) as calls:
        snap = load_live("https://shop.sa", delay=0, total_budget=10)
    assert not any("127.0.0.1" in u for u in calls), f"loopback was requested: {calls}"
    assert snap.fetched["https://shop.sa/robots.txt"]["status"] == "refused"
    assert snap.robots_status == "unreachable"
    assert product_url not in calls, "robots unreadable → assume-disallow, product must be skipped"


def test_ssrf_factory_probe_redirect_to_private_host_is_refused():
    af = _load_factory()
    responses = {"https://shop.sa/cart": (302, "text/html", "", "http://10.0.0.1/admin")}
    with _fake_network(responses) as calls:
        agent = af.run_agent_probes("https://shop.sa", "User-agent: *\nAllow: /\n", delay=0)
    cart = [p for p in agent["checkout"] if p["path"] == "/cart"][0]
    assert cart["status"] == "refused", cart
    assert not any("10.0.0.1" in u for u in calls), f"private host was requested: {calls}"


# ============================================================ robots unreachable ≠ missing
def test_robots_mentioning_captcha_is_kept_and_scored():
    robots = "User-agent: *\nDisallow: /captcha/\n\n" + "".join(
        f"User-agent: {b}\nDisallow: /\n\n" for b in ANSWER_ENGINES)
    responses = {
        "https://shop.sa": (200, "text/html; charset=utf-8", _read(os.path.join(SALLA_REG, "homepage-recaptcha.html"))),
        "https://shop.sa/robots.txt": (200, "text/plain", robots),
    }
    with _fake_network(responses):
        snap = load_live("https://shop.sa", delay=0, total_budget=10)
    assert snap.robots_txt == robots, "a plain-text robots.txt mentioning captcha is not a challenge"
    assert snap.robots_status is None
    snap.platform = detect_platform(snap)
    f = checks.check_ai_access(snap)
    assert f.score == 0, f"all answer engines blocked must score 0, got {f.score}"


def test_robots_unreachable_assumes_disallow_not_missing():
    product_url = "https://shop.sa/ar/some-product/p12345"
    challenge = "<!doctype html><html><body>Just a moment... checking your browser</body></html>"
    for label, robots_entry in (("network error", ConnectionError("reset")),
                                ("bot challenge", (200, "text/html", challenge))):
        responses = {
            "https://shop.sa": (200, "text/html; charset=utf-8", _salla_home_linking_product()),
            "https://shop.sa/robots.txt": robots_entry,
            product_url: (200, "text/html; charset=utf-8", _read(os.path.join(SALLA_REG, "product.html"))),
        }
        with _fake_network(responses) as calls:
            snap = load_live("https://shop.sa", delay=0, total_budget=10)
        assert snap.robots_status == "unreachable", f"{label}: {snap.robots_status}"
        assert snap.robots_txt is None
        # RFC 9309: unreachable robots.txt = complete disallow, homepage included.
        assert calls == ["https://shop.sa/robots.txt"], f"{label}: requested beyond robots: {calls}"
        assert snap.robots_blocked is True and snap.home_html == ""
        assert snap.fetched["https://shop.sa"]["reason"] == "robots-unreadable"
        assert product_url not in calls, f"{label}: product fetched despite assume-disallow"
        snap.platform = detect_platform(snap)
        f = checks.check_ai_access(snap)
        assert f.score == 1, f"{label}: unreachable robots is inconclusive (1), got {f.score}"
        assert not any("لا يوجد ملف robots.txt" in e[1] for e in f.evidence), \
            f"{label}: unreachable robots must not be reported as missing"


# ============================================================ robots.txt read first, honoured everywhere
def test_robots_disallow_blocks_homepage_sitemap_and_llms():
    from storeguard import cli

    af = _load_factory()
    home, rb = "https://shop.sa", "https://shop.sa/robots.txt"
    product_url = "https://shop.sa/ar/some-product/p12345"
    served = {
        home: (200, "text/html; charset=utf-8", _salla_home_linking_product()),
        "https://shop.sa/sitemap.xml": (200, "application/xml", _read(os.path.join(SALLA_REG, "products-sitemap.xml"))),
        "https://shop.sa/llms.txt": (200, "text/plain", "# llms\n"),
        product_url: (200, "text/html; charset=utf-8", _read(os.path.join(SALLA_REG, "product.html"))),
    }
    for robots in ("User-agent: StoreGuard-Audit\nDisallow: /\n", "User-agent: *\nDisallow: /\n"):
        responses = dict(served, **{rb: (200, "text/plain", robots)})
        with _fake_network(responses) as calls:
            snap = load_live(home, delay=0, total_budget=10)
        assert calls == [rb], f"{robots!r}: requested beyond robots.txt: {calls}"
        assert snap.robots_blocked is True
        assert snap.home_html == "" and snap.sitemap_xml is None and snap.llms_txt is None
        assert snap.fetched[home]["reason"] == "robots-disallow"
        # Neither entry point scores a store it was told not to crawl.
        with tempfile.TemporaryDirectory() as td, _fake_network(responses) as calls, \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc_cli = cli.main(["audit", home, "--out", os.path.join(td, "r.html")])
            rc_af = af.main([home, "--outdir", td, "--no-pdf", "--delay", "0"])
            written = os.listdir(td)
        assert (rc_cli, rc_af) == (6, 6), f"{robots!r}: exit codes {rc_cli}, {rc_af}"
        assert written == [], f"{robots!r}: report written for a disallowed store: {written}"
        assert set(calls) == {rb}, f"{robots!r}: {calls}"

    # Path-level disallows are honoured for sitemap.xml and llms.txt too.
    responses = dict(served, **{rb: (200, "text/plain",
                                     "User-agent: *\nDisallow: /sitemap.xml\nDisallow: /llms.txt\n")})
    with _fake_network(responses) as calls:
        snap = load_live(home, delay=0, total_budget=10)
    assert snap.home_html and snap.robots_blocked is False
    for u in ("https://shop.sa/sitemap.xml", "https://shop.sa/llms.txt"):
        assert u not in calls, f"{u} requested despite Disallow"
        assert snap.fetched[u]["reason"] == "robots-disallow"
    assert snap.sitemap_xml is None and snap.llms_txt is None

    # Recorded operator consent is the only override.
    responses = dict(served, **{rb: (200, "text/plain", "User-agent: *\nDisallow: /\n")})
    with _fake_network(responses) as calls:
        snap = load_live(home, delay=0, total_budget=10, consent_override=True)
    assert snap.robots_blocked is False and snap.home_html and snap.sitemap_xml
    assert snap.llms_txt == "# llms\n" and product_url in calls


def test_robots_of_redirect_host_governs_homepage():
    home, rb = "https://shop.sa", "https://shop.sa/robots.txt"
    responses = {
        rb: (200, "text/plain", "User-agent: *\nAllow: /\n"),
        home: (301, "text/html", "", "https://www.shop.sa/"),
        "https://www.shop.sa/": (200, "text/html; charset=utf-8", "<html><body>home</body></html>"),
        "https://www.shop.sa/robots.txt": (200, "text/plain", "User-agent: StoreGuard-Audit\nDisallow: /\n"),
    }
    with _fake_network(responses) as calls:
        snap = load_live(home, delay=0, total_budget=10)
    assert snap.robots_blocked is True and snap.home_html == ""
    # The www homepage is never requested: its robots.txt is read at the redirect.
    assert calls == [rb, home, "https://www.shop.sa/robots.txt"], calls
    assert snap.fetched["https://www.shop.sa/"]["reason"] == "robots-disallow"

    # When the destination allows us, the redirect is followed after its robots.txt.
    allowed = dict(responses, **{"https://www.shop.sa/robots.txt": (200, "text/plain", "User-agent: *\nAllow: /\n")})
    with _fake_network(allowed) as calls:
        snap = load_live(home, delay=0, total_budget=10)
    assert snap.robots_blocked is False and "home" in snap.home_html
    assert calls[:4] == [rb, home, "https://www.shop.sa/robots.txt", "https://www.shop.sa/"], calls
    assert snap.base_url == "https://www.shop.sa"


def test_same_host_homepage_redirect_to_disallowed_path_is_not_followed():
    home, rb = "https://shop.sa", "https://shop.sa/robots.txt"
    responses = {
        rb: (200, "text/plain", "User-agent: *\nDisallow: /private\n"),
        home: (302, "text/html", "", "/private/home"),
        "https://shop.sa/private/home": (200, "text/html; charset=utf-8", "<html><body>secret</body></html>"),
    }
    with _fake_network(responses) as calls:
        snap = load_live(home, delay=0, total_budget=10)
    assert snap.robots_blocked is True and snap.home_html == ""
    assert calls == [rb, home], f"disallowed redirect target was requested: {calls}"
    assert snap.fetched["https://shop.sa/private/home"]["reason"] == "robots-disallow"

    # An allowed same-host redirect is still followed, without re-reading robots.
    responses[rb] = (200, "text/plain", "User-agent: *\nAllow: /\n")
    with _fake_network(responses) as calls:
        snap = load_live(home, delay=0, total_budget=10)
    assert snap.robots_blocked is False and "secret" in snap.home_html
    assert calls[:3] == [rb, home, "https://shop.sa/private/home"], calls


def test_redirect_hops_are_throttled_and_robots_checked():
    # safe_get: every hop after the first waits hop_delay; a rejected hop is not followed.
    class Resp:
        def __init__(self, url, status, location=None):
            self.url, self.status_code = url, status
            self.headers = {"location": location} if location else {}

    chain = {"https://shop.sa/a": ("https://shop.sa/b"), "https://shop.sa/b": ("https://shop.sa/c")}

    class Client(_StreamFixture):
        def __init__(self):
            self.calls = []

        def get(self, url, follow_redirects=False):
            self.calls.append(url)
            nxt = chain.get(url)
            return Resp(url, 301, nxt) if nxt else Resp(url, 200)

    sleeps = []
    saved_sleep = time.sleep
    time.sleep = sleeps.append
    try:
        client = Client()
        r = crawler.safe_get(client, "https://shop.sa/a", resolver=_public_resolver, hop_delay=5)
        assert r.status_code == 200 and client.calls == ["https://shop.sa/a", "https://shop.sa/b", "https://shop.sa/c"]
        assert sleeps == [5, 5], f"each redirect hop must be throttled: {sleeps}"
        client = Client()
        r = crawler.safe_get(client, "https://shop.sa/a", resolver=_public_resolver,
                             may_follow=lambda t: not t.endswith("/b"))
        assert r.status_code == 301 and client.calls == ["https://shop.sa/a"]
    finally:
        time.sleep = saved_sleep

    # Live crawl: a sitemap redirect into a disallowed path is never requested,
    # while a robots.txt redirect is still followed (RFC 9309).
    home, rb = "https://shop.sa", "https://shop.sa/robots.txt"
    responses = {
        rb: (301, "text/plain", "", "https://shop.sa/robots-live.txt"),
        "https://shop.sa/robots-live.txt": (200, "text/plain", "User-agent: *\nDisallow: /private\n"),
        home: (200, "text/html; charset=utf-8", "<html><body>home</body></html>"),
        "https://shop.sa/sitemap.xml": (301, "application/xml", "", "/private/sitemap.xml"),
        "https://shop.sa/private/sitemap.xml": (200, "application/xml", "<urlset/>"),
    }
    with _fake_network(responses) as calls:
        snap = load_live(home, delay=0, total_budget=10)
    assert snap.robots_txt and "Disallow: /private" in snap.robots_txt, "robots redirect must be followed"
    assert "https://shop.sa/private/sitemap.xml" not in calls, f"disallowed redirect followed: {calls}"
    assert snap.sitemap_xml is None


def test_robots_query_rules_apply_to_discovered_urls():
    product_url = "https://shop.sa/product?id=5"
    cat_url = "https://shop.sa/category?c=2"
    served = {
        "https://shop.sa": (200, "text/html; charset=utf-8",
                            '<html><body><a href="/category?c=2">c</a></body></html>'),
        "https://shop.sa/sitemap.xml": (200, "application/xml",
                                        f"<urlset><url><loc>{product_url}</loc></url></urlset>"),
        product_url: (200, "text/html; charset=utf-8", "<html><body>product</body></html>"),
        cat_url: (200, "text/html; charset=utf-8", "<html><body>category</body></html>"),
    }
    for robots, allowed in (("User-agent: *\nDisallow: /*?\n", False),
                            ("User-agent: *\nAllow: /\n", True)):
        responses = dict(served, **{"https://shop.sa/robots.txt": (200, "text/plain", robots)})
        with _fake_network(responses) as calls:
            snap = load_live("https://shop.sa", delay=0, total_budget=10)
        assert (product_url in calls) is allowed, f"{robots!r}: {calls}"
        assert (cat_url in calls) is allowed, f"{robots!r}: {calls}"
        if allowed:
            assert snap.product_html and snap.collection_html
        else:
            assert snap.fetched[product_url]["reason"] == "robots-disallow"
            assert snap.product_html == "" and snap.collection_html == ""


# ============================================================ product ranking across sources
def test_homepage_product_outranks_sitemap_text_page():
    general = _read(os.path.join(SALLA_REG, "general-sitemap.xml"))
    product = _read(os.path.join(SALLA_REG, "product.html"))
    product_url = "https://shop.sa/ar/some-product/p12345"
    base = {
        "https://shop.sa": (200, "text/html; charset=utf-8", _salla_home_linking_product()),
        "https://shop.sa/robots.txt": (200, "text/plain", "User-agent: *\nAllow: /\n"),
        "https://shop.sa/p/about-us": (200, "text/html; charset=utf-8", "<html><body>من نحن</body></html>"),
        product_url: (200, "text/html; charset=utf-8", product),
    }
    scenarios = {
        # index whose products child is down: only general.xml (about-us) is read
        "index, products.xml 503": {
            "https://shop.sa/sitemap.xml": (200, "application/xml", _read(os.path.join(SALLA_REG, "sitemap-index.xml"))),
            "https://shop.sa/sitemaps/general.xml": (200, "application/xml", general),
            "https://shop.sa/sitemaps/products.xml": (503, "text/html", ""),
        },
        # plain urlset that lists only informational pages
        "plain pages urlset": {
            "https://shop.sa/sitemap.xml": (200, "application/xml", general),
        },
    }
    for label, extra in scenarios.items():
        with _fake_network(dict(base, **extra)) as calls:
            snap = load_live("https://shop.sa", delay=0, total_budget=10)
        assert snap.product_html == product, f"{label}: About page graded as product page"
        assert "https://shop.sa/p/about-us" not in calls, f"{label}: {calls}"


# ============================================================ factory: robots 5xx / unreachable
def test_factory_unreadable_robots_assumes_disallow_and_is_not_open():
    af = _load_factory()
    factory_only = ("/.well-known/mcp.json", "/mcp", "/.well-known/ai-plugin.json",
                    "/feed.xml", "/sitemap_products_1.xml", "/cart", "/checkout")
    for expected, robots_entry in (("5xx", (503, "text/html", "")),
                                   ("unreachable", ConnectionError("reset"))):
        responses = {
            "https://shop.sa": (200, "text/html; charset=utf-8", _salla_home_linking_product()),
            "https://shop.sa/robots.txt": robots_entry,
        }
        err, cli_err = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as td, _fake_network(responses) as calls:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                rc = af.main(["https://shop.sa", "--outdir", td, "--no-pdf", "--delay", "0"])
            written = os.listdir(td)
        from storeguard import cli
        with tempfile.TemporaryDirectory() as td, _fake_network(responses):
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(cli_err):
                rc_cli = cli.main(["audit", "https://shop.sa", "--out", os.path.join(td, "r.html")])
        # The CLI names the real cause, never an explicit user-agent block.
        assert rc_cli == 6, f"{expected}: cli exit {rc_cli}"
        assert "unreadable" in cli_err.getvalue() and "disallows our user-agent" not in cli_err.getvalue(), \
            cli_err.getvalue()
        # RFC 9309 assume-disallow covers the homepage: no audit, no report.
        assert rc == 6, f"{expected}: factory exit {rc}"
        assert written == [], f"{expected}: report written for an unreadable-robots store: {written}"
        assert "unreadable" in err.getvalue() and expected in err.getvalue(), err.getvalue()
        assert calls == ["https://shop.sa/robots.txt"], f"{expected}: requested beyond robots: {calls}"
        requested = [u for u in calls if any(u.endswith(path) for path in factory_only)]
        assert requested == [], f"{expected}: requested after assume-disallow: {requested}"


# ============================================================ meta (33) + nav (23) + perf (22)
def test_og_via_name_attribute():
    html = ('<html lang="ar" dir="rtl"><head><title>عنوان مناسب للطول المطلوب هنا</title>'
            '<meta name="Description" content="' + "وصف كافٍ لاختبار الحد الأدنى لطول وصف الميتا في المتجر العربي هنا تماما." + '">'
            '<meta name="og:title" content="t"><meta name="og:description" content="d">'
            '<meta name="og:image" content="i"><meta name="twitter:card" content="summary"></head><body></body></html>')
    snap = _snap(home_html=html)
    f = checks.check_meta_social(snap)
    assert any("Open Graph كاملة" in e[1] for e in f.evidence), "og via name= must be detected"


def test_navigation_excludes_non_content_links():
    html = ('<html><body>'
            '<a href="#">top</a><a href="javascript:void(0)">x</a><a href="mailto:a@b.c">m</a>'
            '<a href="tel:+9665">t</a><a href="/oud">a</a><a href="/musk">b</a></body></html>')
    snap = _snap(home_html=html)
    f = checks.check_navigation(snap)
    line = [e for e in f.evidence if "نظيفة" in e[1]][0]
    assert line[0] is True, "only /oud,/musk count; #,js,mailto,tel excluded → 100% clean"


def test_module_scripts_not_render_blocking():
    html = '<html><head><script type="module" src="/a.js"></script></head><body><img src="/x.webp" alt="a" loading="lazy"></body></html>'
    snap = _snap(home_html=html)
    f = checks.check_performance(snap)
    blk = [e for e in f.evidence if "سكربتات حاجبة" in e[1]][0]
    assert "0" in blk[1], "type=module must not count as render-blocking"


# ============================================================ receipt (19)
def test_receipt_determinism_and_recompute():
    snap = load_offline(os.path.join(FIX, "goodstore"))
    findings = run_all(snap)
    dt = datetime(2026, 7, 20, 12, 34, tzinfo=timezone.utc)
    r1 = receipt.build(snap, findings, dt)
    r2 = receipt.build(snap, findings, dt)
    assert r1["receipt"] == r2["receipt"], "receipt must be deterministic"
    assert r1["generated_at"] == "2026-07-20T12:34Z", "ISO-minute timestamp"
    assert "home_html" in r1["inputs"] and "robots_txt" in r1["inputs"]
    # A different minute changes the receipt.
    r3 = receipt.build(snap, findings, datetime(2026, 7, 20, 12, 35, tzinfo=timezone.utc))
    assert r3["receipt"] != r1["receipt"]


def test_receipt_recompute_from_json_export():
    from storeguard import cli
    with tempfile.TemporaryDirectory() as td:
        jp = os.path.join(td, "r.json")
        _saved = sys.stdout
        try:
            sys.stdout = io.StringIO()
            rc = cli.main(["audit", os.path.join(FIX, "goodstore"), "--offline", "--json", jp])
        finally:
            sys.stdout = _saved
        assert rc == 0
        export = json.load(open(jp, encoding="utf-8"))
    for key in ("receipt", "generated_at", "inputs", "payload_sha256", "fetched"):
        assert key in export, f"JSON export missing {key}"
    assert export["categories"]["ai_access"]["evidence"][0].get("kind") in ("score", "info")
    recomputed = receipt.recompute_from_export(export)
    assert recomputed == export["receipt"], "receipt must recompute from the JSON export alone"


def _audit_to(td, fixture="goodstore"):
    from storeguard import cli
    jp, hp = os.path.join(td, "r.json"), os.path.join(td, "r.html")
    with contextlib.redirect_stdout(io.StringIO()):
        rc = cli.main(["audit", os.path.join(FIX, fixture), "--offline", "--json", jp, "--out", hp])
    assert rc == 0
    return jp, hp


def _verify_rc(jp, hp=None):
    from storeguard import cli
    out = io.StringIO()
    argv = ["verify", jp] + (["--html", hp] if hp else [])
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        rc = cli.main(argv)
    return rc, out.getvalue()


def _rewrite_json(jp, mutate):
    export = json.load(open(jp, encoding="utf-8"))
    mutate(export)
    with open(jp, "w", encoding="utf-8") as fh:
        json.dump(export, fh, ensure_ascii=False)


def test_verify_cli_accepts_an_untouched_report():
    for fixture in ("goodstore", "badstore"):
        with tempfile.TemporaryDirectory() as td:
            jp, hp = _audit_to(td, fixture)
            rc, out = _verify_rc(jp, hp)
            assert rc == 0, f"{fixture}: untouched report must verify: {out}"
            assert "VERIFIED" in out and "FAIL" not in out, out
            export = json.load(open(jp, encoding="utf-8"))
            assert export["receipt"] in out, "the verified receipt is echoed in full"


def test_verify_cli_catches_headline_tampering_the_receipt_does_not_bind():
    """total/grade/excluded sit outside the receipt payload; verify recomputes them."""
    def bump_total(e):
        e["total"] = 99.0

    def bump_grade(e):
        e["grade"], e["grade_ar"] = "A", "أ"

    def exclude_weak(e):
        weakest = min(e["categories"], key=lambda k: e["categories"][k]["score"])
        e["excluded"] = [weakest]
        e["categories"][weakest]["weight_excluded"] = True

    for label, mutate in (("total", bump_total), ("grade", bump_grade), ("excluded", exclude_weak)):
        with tempfile.TemporaryDirectory() as td:
            jp, _ = _audit_to(td, "badstore")
            _rewrite_json(jp, mutate)
            export = json.load(open(jp, encoding="utf-8"))
            assert receipt.recompute_from_export(export) == export["receipt"], \
                f"{label}: precondition — the receipt alone does not catch this edit"
            rc, out = _verify_rc(jp)
            assert rc == 7, f"{label}: tampered headline verified: {out}"
            assert f"FAIL  {label}" in out and "NOT VERIFIED" in out, out


def test_verify_cli_catches_evidence_and_html_tampering():
    def soften_evidence(e):
        first = next(iter(e["categories"].values()))
        first["evidence"][0]["text"] += " (edited)"

    def raise_score(e):
        k = min(e["categories"], key=lambda c: e["categories"][c]["score"])
        e["categories"][k]["score"] = 3

    for label, mutate in (("evidence", soften_evidence), ("score", raise_score)):
        with tempfile.TemporaryDirectory() as td:
            jp, _ = _audit_to(td, "badstore")
            _rewrite_json(jp, mutate)
            rc, out = _verify_rc(jp)
            assert rc == 7 and "FAIL  receipt" in out, f"{label}: {out}"

    with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as other:
        jp, hp = _audit_to(td)
        _, hp2 = _audit_to(other, "badstore")
        rc, out = _verify_rc(jp, hp2)   # someone else's HTML attached to this JSON
        assert rc == 7 and "FAIL  html_receipt" in out, out
        with open(hp, "w", encoding="utf-8") as fh:
            fh.write("<html><body>no footer</body></html>")
        rc, out = _verify_rc(jp, hp)
        assert rc == 7 and "no receipt" in out, out


def test_verify_cli_unreadable_inputs_exit_3():
    with tempfile.TemporaryDirectory() as td:
        missing = os.path.join(td, "missing.json")
        assert _verify_rc(missing)[0] == 3
        garbage = os.path.join(td, "g.json")
        for body in ("{not json", "[1, 2]"):
            with open(garbage, "w", encoding="utf-8") as fh:
                fh.write(body)
            assert _verify_rc(garbage)[0] == 3, body
        with open(garbage, "w", encoding="utf-8") as fh:
            json.dump({"categories": {"ai_access": {"score": 1}}}, fh)
        rc, out = _verify_rc(garbage)
        assert rc == 7 and "malformed" in out, out


def test_factory_deliverable_verifies_and_prints_the_verify_command():
    af = _load_factory()
    home = "https://shop.sa"
    responses = {
        home: (200, "text/html; charset=utf-8", _salla_home_linking_product()),
        "https://shop.sa/robots.txt": (200, "text/plain", "User-agent: *\nAllow: /\n"),
        "https://shop.sa/sitemap.xml": (200, "application/xml",
                                        _read(os.path.join(SALLA_REG, "products-sitemap.xml"))),
        "https://shop.sa/ar/some-product/p12345": (200, "text/html; charset=utf-8",
                                                   _read(os.path.join(SALLA_REG, "product.html"))),
    }
    out = io.StringIO()
    with tempfile.TemporaryDirectory() as td, _fake_network(responses):
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            rc = af.main([home, "--outdir", td, "--no-pdf", "--delay", "0", "--slug", "d"])
        assert rc == 0, out.getvalue()
        jp, hp = os.path.join(td, "d.json"), os.path.join(td, "d.html")
        html_text = open(hp, encoding="utf-8").read()
        results = receipt.verify_export(json.load(open(jp, encoding="utf-8")), html_text)
    assert all(ok for ok, _, _ in results), results
    assert "deliverable verified" in out.getvalue()
    assert "python -m storeguard verify report.json --html report.html" in html_text


# ============================================================ per-check isolation (5)
def test_per_check_isolation():
    orig = checks.ALL_CHECKS

    def boom(snap):
        raise RuntimeError("injected")

    try:
        checks.ALL_CHECKS = [("ai_access", boom)] + [c for c in orig if c[0] != "ai_access"]
        snap = load_offline(os.path.join(FIX, "goodstore"))
        findings = run_all(snap)
    finally:
        checks.ALL_CHECKS = orig
    assert findings["ai_access"].score == 0
    assert any("تعذّر الفحص" in e[1] for e in findings["ai_access"].evidence)
    assert findings["product_schema"].score == 3, "other checks must still run"


# ============================================================ Arabic plurals (35)
def test_arabic_plural_agreement():
    assert ar_count(1, "link") == "رابط واحد"
    assert ar_count(2, "link") == "رابطان"
    assert ar_count(5, "link") == "5 روابط", ar_count(5, "link")
    assert ar_count(15, "char") == "15 حرفاً"
    assert ar_count(4, "action") == "4 إجراءات"
    assert ar_count(8, "field") == "8 حقول"


# ============================================================ rubric renormalisation (10)
def test_total_score_renormalisation_exact():
    perfect = {k: 3 for k, _ in checks.ALL_CHECKS}
    assert total_score(perfect) == 100.0
    assert total_score(perfect, {"llms_txt"}) == 100.0, "perfect store stays 100 after exclusion"
    missing_llms = dict(perfect, llms_txt=0)
    assert total_score(missing_llms) == 90.0
    assert total_score(missing_llms, {"llms_txt"}) == 100.0, "exclusion renormalises to 100"


# ============================================================ regression (original fixtures)
def test_original_fixtures_regression():
    bad = load_offline(os.path.join(FIX, "badstore"))
    bf = run_all(bad)
    bt = total_score({k: f.score for k, f in bf.items()})
    assert bt < 30, f"badstore must stay low, got {bt}"

    good = load_offline(os.path.join(FIX, "goodstore"))
    gf = run_all(good)
    gt = total_score({k: f.score for k, f in gf.items()})
    assert gt >= 95, f"goodstore must stay 95+, got {gt}"


# ============================================================ evidence/score coherence (i,13)
def test_evidence_lines_are_three_tuples_with_kinds():
    snap = load_offline(os.path.join(FIX, "goodstore"))
    findings = run_all(snap)
    for f in findings.values():
        for e in f.evidence:
            assert len(e) == 3 and e[2] in ("score", "info"), f"bad evidence tuple: {e}"
    # twitter:card now has an evidence line.
    ms = findings["meta_social"]
    assert any("twitter" in e[1].lower() for e in ms.evidence), "twitter:card evidence line missing"
    # hreflang / inline CSS are info-only (do not affect score).
    aq = findings["arabic_quality"]
    assert any(e[2] == "info" and "hreflang" in e[1] for e in aq.evidence)
    perf = findings["performance"]
    assert any(e[2] == "info" and "CSS" in e[1] for e in perf.evidence)


# ============================================================ streamed acquisition limits
def _counted_stream(chunks):
    import httpx

    class CountedStream(httpx.SyncByteStream):
        def __init__(self):
            self.read = 0
            self.closed = False

        def __iter__(self):
            for chunk in chunks:
                self.read += 1
                yield chunk

        def close(self):
            self.closed = True

    return CountedStream()


@contextlib.contextmanager
def _mock_transport(handler):
    import httpx
    original = crawler._pinned_transport
    crawler._pinned_transport = lambda _module, resolver=None: httpx.MockTransport(handler)
    try:
        yield
    finally:
        crawler._pinned_transport = original


def test_live_body_cap_stops_chunked_transfer_and_closes_response():
    import httpx
    stream = _counted_stream([b"x" * 32] * 1000)

    def handler(request):
        assert request.headers["accept-encoding"] == "identity"
        if request.url.path == "/robots.txt":
            return httpx.Response(200, stream=httpx.ByteStream(b"User-agent: *\nAllow: /\n"))
        if request.url.path == "/":
            return httpx.Response(200, headers={"content-type": "text/html"}, stream=stream)
        return httpx.Response(404)

    with _mock_transport(handler):
        snap = load_live("https://shop.sa", delay=0, max_bytes=64, resolver=_public_resolver)
    assert stream.read == 3, "stop on the first chunk beyond the cap, not after the full body"
    assert stream.closed, "an oversized response must release the connection"
    assert snap.home_html == "", "do not score a truncated document as a complete page"
    assert snap.fetched["https://shop.sa"]["response_limit"] is True


def test_oversized_robots_is_unreadable_and_prevents_homepage_request():
    import httpx
    stream = _counted_stream([b"User-agent: *\nAllow: /\n"] * 1000)
    calls = []

    def handler(request):
        calls.append(request.url.path)
        return httpx.Response(200, headers={"content-length": "1000000"}, stream=stream)

    with _mock_transport(handler):
        snap = load_live("https://shop.sa", delay=0, max_bytes=64, resolver=_public_resolver)
    assert calls == ["/robots.txt"]
    assert stream.read == 0 and stream.closed
    assert snap.robots_status == "unreachable" and snap.robots_blocked


def test_streamed_redirect_does_not_download_unused_body_and_preserves_final_bytes():
    import httpx
    redirect = _counted_stream([b"x" * 4096] * 1000)
    final = _counted_stream([b"hello", b" world"])
    calls = []

    def handler(request):
        calls.append(request.url.path)
        if request.url.path == "/start":
            return httpx.Response(302, headers={"location": "/end"}, stream=redirect)
        return httpx.Response(200, stream=final)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        response = crawler.safe_get(client, "https://shop.sa/start", max_bytes=11,
                                    resolver=_public_resolver)
    assert calls == ["/start", "/end"]
    assert redirect.read == 0 and redirect.closed
    assert response.content == b"hello world" and final.closed


def test_compressed_body_cannot_bypass_acquisition_limit():
    import httpx
    stream = _counted_stream([b"not consumed"])
    with httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(
            200, headers={"content-encoding": "gzip"}, stream=stream))) as client:
        try:
            crawler.safe_get(client, "https://shop.sa", max_bytes=64, resolver=_public_resolver)
        except crawler.ResponseLimitError as exc:
            assert "identity" in str(exc)
        else:
            raise AssertionError("a server ignoring identity encoding must be refused before decoding")
    assert stream.read == 0 and stream.closed


def test_supplemental_probe_uses_streaming_cap_too():
    import httpx
    stream = _counted_stream([b"x" * 100_000] * 1000)
    factory = _load_factory()
    with httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(
            200, stream=stream))) as client:
        result = factory._probe(client, "https://shop.sa", "/llms.txt", None,
                                delay=0, resolver=_public_resolver)
    assert result["status"] == -1 and result["len"] == 0
    assert stream.read == 3 and stream.closed


# ---------------------------------------------------------------- runner
def _run_all_tests():
    tests = [(name, obj) for name, obj in sorted(globals().items())
             if name.startswith("test_") and callable(obj)]
    passed, failed = 0, []
    for name, fn in tests:
        try:
            fn()
            passed += 1
            print(f"  PASS  {name}")
        except Exception as e:  # noqa: BLE001
            failed.append((name, e))
            print(f"  FAIL  {name}: {e.__class__.__name__}: {e}")
    print(f"\n{passed}/{len(tests)} passed, {len(failed)} failed")
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(_run_all_tests())
