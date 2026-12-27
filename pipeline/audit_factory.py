"""STEADYWRK — Store Guard / درع المتجر : Audit Fulfilment Factory.

One command: store URL -> live Store Guard audit (10-category rubric) +
supplemental Agent Access probes -> branded bilingual (Arabic-first RTL +
English executive summary) print-ready HTML -> PDF via headless Chrome/Edge.

    python pipeline/audit_factory.py https://store.example.com --label "اسم المتجر"

Integrity rules inherited from the audit methodology skill:
  * The Arabic report body is the ORIGINAL, not a translation.
  * The Store Guard score comes ONLY from storeguard/checks.py. The supplemental
    Agent Access probes in this file are ADDITIVE and explicitly NON-SCORING, so
    the sha256 receipt still recomputes from the engine's JSON export alone.
  * Every finding is traceable to a fetched body / HTTP status recorded here.
  * Live crawling honours the target's robots.txt for our own UA. No override.

Exit codes: 0 ok · 2 homepage unreachable · 4 bad invocation or unsafe target
(non-HTTPS / non-public host) · 5 PDF render failed · 6 robots.txt disallows our
UA from the homepage (not audited).
"""
from __future__ import annotations

import argparse
import html
import json
import math
import os
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

ENGINE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "storeguard")
ENGINE_DIR = os.path.abspath(ENGINE_DIR)
if ENGINE_DIR not in sys.path:
    sys.path.insert(0, ENGINE_DIR)

from storeguard import receipt as _receipt              # noqa: E402
from storeguard.checks import run_all                   # noqa: E402
from storeguard.crawler import (                        # noqa: E402
    UnsafeTargetError, _robots_target, live_client_kwargs, load_live, safe_get,
)
from storeguard.robots import RobotsTxt                 # noqa: E402
from storeguard.rubric import (                         # noqa: E402
    ANSWER_ENGINES, CATEGORIES, grade_letter, total_score,
)

UA = "StoreGuard-Audit/0.3.0 (+AI-readiness audit; contact: v@steadywrk.org)"
BRAND_AR = "درع المتجر"
BRAND_EN = "Store Guard"
ORG = "STEADYWRK"

# --------------------------------------------------------------------------
# Supplemental Agent Access probes — NON-SCORING, evidence-only.
# Each entry: (path, key, label_ar, label_en)
# --------------------------------------------------------------------------
AGENT_PROBES = [
    ("/robots.txt",                  "robots",     "ملف robots.txt",              "robots.txt"),
    ("/llms.txt",                    "llms",       "ملف llms.txt",                "llms.txt"),
    ("/sitemap.xml",                 "sitemap",    "خريطة الموقع",                "XML sitemap"),
    ("/.well-known/mcp.json",        "mcp_wk",     "تعريف MCP القياسي",           "MCP well-known descriptor"),
    ("/mcp",                         "mcp_root",   "نقطة MCP",                    "MCP endpoint"),
    ("/.well-known/ai-plugin.json",  "ai_plugin",  "تعريف إضافة الذكاء الاصطناعي", "AI plugin manifest"),
    ("/feed.xml",                    "feed_xml",   "تغذية المنتجات feed.xml",     "Product feed (feed.xml)"),
    ("/sitemap_products_1.xml",      "feed_prod",  "خريطة المنتجات",              "Product sitemap"),
]

CHECKOUT_PATHS = [("/cart", "سلة الشراء", "Cart"), ("/checkout", "صفحة الدفع", "Checkout")]

# Upper bound for --delay (seconds between requests).
MAX_DELAY_S = 60.0

# robots.txt outcomes under which RFC 9309 says: assume complete disallow.
ROBOTS_ASSUME_DISALLOW = ("5xx", "unreachable")


def _probe(client, base, path, robots, delay=1.0, assume_disallow=False, resolver=None):
    """One throttled, robots-respecting GET. Returns an evidence dict."""
    url = urljoin(base + "/", path.lstrip("/"))
    if assume_disallow and path != "/robots.txt":
        return {"url": url, "path": path, "status": None, "ct": "",
                "len": 0, "blocked": True,
                "note_ar": "تعذّرت قراءة robots.txt — يُفترض المنع وفق RFC 9309، لم نطلبه",
                "note_en": "robots.txt unreadable (5xx/unreachable) — assume-disallow per RFC 9309; not requested"}
    if robots is not None and not robots.can_fetch(UA, path):
        return {"url": url, "path": path, "status": None, "ct": "",
                "len": 0, "blocked": True, "note_ar": "ممنوع بموجب robots.txt — لم نطلبه",
                "note_en": "Disallowed by robots.txt for our UA — not requested"}
    time.sleep(delay)
    try:
        r = safe_get(
            client, url, resolver=resolver, hop_delay=delay, max_bytes=200_000,
            # Redirect hops are throttled too, and followed only on the audited
            # authority and only where robots.txt allows.
            may_follow=lambda t: (urlparse(t).netloc == urlparse(url).netloc
                                  and (robots is None or robots.can_fetch(UA, _robots_target(t)))),
        )
    except UnsafeTargetError as e:
        return {"url": url, "path": path, "status": "refused", "ct": "", "len": 0,
                "blocked": False, "note_ar": "رُفض عنوان غير عام أو غير آمن",
                "note_en": f"Unsafe target refused ({e})"}
    except Exception as e:  # network-level failure is evidence too
        return {"url": url, "path": path, "status": -1, "ct": "", "len": 0,
                "blocked": False, "note_ar": f"تعذّر الاتصال ({type(e).__name__})",
                "note_en": f"Connection failed ({type(e).__name__})"}
    body = r.content
    ct = r.headers.get("content-type", "")
    looks_html = ("html" in ct.lower()) or body[:400].lstrip().lower().startswith(b"<!doctype html")
    return {"url": url, "path": path, "status": r.status_code, "ct": ct,
            "len": len(r.content), "blocked": False, "looks_html": looks_html,
            "final": str(r.url), "note_ar": "", "note_en": ""}


def run_agent_probes(base, robots_txt, delay=1.0, robots_status=None, resolver=None):
    """Supplemental agent-accessibility evidence. Never touches the score."""
    import httpx
    robots = RobotsTxt.parse(robots_txt) if robots_txt else None
    assume_disallow = robots_status in ROBOTS_ASSUME_DISALLOW
    out = {"probes": [], "checkout": []}
    # The same pinned, proxy-free client as the live crawl: a probe must not
    # re-resolve a name to an address that was never validated.
    with httpx.Client(**live_client_kwargs(httpx, timeout=20.0, headers={"User-Agent": UA},
                                           resolver=resolver)) as c:
        for path, key, lab_ar, lab_en in AGENT_PROBES:
            p = _probe(c, base, path, robots, delay, assume_disallow, resolver)
            p.update({"key": key, "label_ar": lab_ar, "label_en": lab_en})
            out["probes"].append(p)
        for path, lab_ar, lab_en in CHECKOUT_PATHS:
            p = _probe(c, base, path, robots, delay, assume_disallow, resolver)
            p.update({"key": "checkout", "label_ar": lab_ar, "label_en": lab_en})
            out["checkout"].append(p)
    return out


def blocked_answer_engines(robots_txt):
    """Deterministically recompute which answer engines cannot fetch '/'."""
    if not robots_txt:
        return []
    r = RobotsTxt.parse(robots_txt)
    return [b for b in ANSWER_ENGINES if not r.can_fetch(b, "/")]


def page_weight_facts(snap):
    """Raw measured page facts — stated as measurements, never as a CWV score."""
    h = snap.home_html or ""
    return {
        "home_bytes": len(h.encode("utf-8", "ignore")),
        "script_tags": h.lower().count("<script"),
        "img_tags": h.lower().count("<img"),
        "lazy_imgs": h.lower().count('loading="lazy"'),
        "webp_or_avif": h.lower().count(".webp") + h.lower().count(".avif"),
    }


# --------------------------------------------------------------------------
# Rendering
# --------------------------------------------------------------------------
E = lambda s: html.escape(str(s), quote=True)  # noqa: E731

SEVERITY = {
    0: ("حرج", "Critical", "sev-crit"),
    1: ("مرتفع", "High", "sev-high"),
    2: ("متوسط", "Medium", "sev-med"),
    3: ("سليم", "Pass", "sev-ok"),
}

CSS = """
@page { size: A4; margin: 16mm 14mm 18mm 14mm; }
* { box-sizing: border-box; }
body { margin:0; background:#fff; color:#14181d;
  font-family:"Segoe UI","Noto Naskh Arabic","Tahoma",system-ui,sans-serif;
  font-size:11.2pt; line-height:1.75; }
.wrap { max-width: 190mm; margin:0 auto; padding: 6mm 0; }
h1,h2,h3 { line-height:1.35; margin:0 0 .4em; }
h2 { font-size:15pt; border-bottom:2px solid #0f4c5c; padding-bottom:.25em;
     margin-top:1.6em; color:#0f4c5c; }
h3 { font-size:12pt; margin-top:1.1em; }
section { break-inside: avoid-page; }
.cover { border:1px solid #d7dee3; border-top:6px solid #0f4c5c;
  padding:9mm 8mm; margin-bottom:6mm; background:#fbfcfd; }
.brand { display:flex; justify-content:space-between; align-items:flex-start;
  gap:10mm; flex-wrap:wrap; }
.brand .ar { font-size:21pt; font-weight:700; color:#0f4c5c; }
.brand .en { font-size:9.5pt; letter-spacing:.16em; text-transform:uppercase;
  color:#5d6b74; }
.gradebox { text-align:center; border:2px solid #0f4c5c; border-radius:6px;
  padding:4mm 7mm; min-width:34mm; }
.gradebox .letter { font-size:30pt; font-weight:800; color:#0f4c5c; line-height:1; }
.gradebox .num { font-size:10pt; color:#5d6b74; }
.scope { background:#eef4f6; border-inline-start:4px solid #0f4c5c;
  padding:4mm 5mm; margin:5mm 0; font-size:10.2pt; }
.loss { background:#fdf3f2; border-inline-start:4px solid #a4303f;
  padding:4mm 5mm; margin:5mm 0; }
table { width:100%; border-collapse:collapse; margin:.7em 0; font-size:10pt; }
th,td { border:1px solid #dbe2e7; padding:2.1mm 2.6mm; text-align:start;
  vertical-align:top; }
th { background:#0f4c5c; color:#fff; font-weight:600; }
tbody tr:nth-child(even) { background:#f7fafb; }
.sev-crit { color:#8f1d2b; font-weight:700; }
.sev-high { color:#a8560f; font-weight:700; }
.sev-med  { color:#7a6a12; font-weight:600; }
.sev-ok   { color:#1d6b45; font-weight:600; }
.ev { margin:.35em 0 .35em 0; padding-inline-start:1.1em; }
.ev li { margin:.2em 0; }
.ev .no  { color:#8f1d2b; }
.ev .yes { color:#1d6b45; }
.tag { display:inline-block; font-size:8.2pt; padding:.5mm 1.8mm; border-radius:3px;
  background:#e6ebee; color:#4a5860; margin-inline-start:.4em; white-space:nowrap; }
code, pre { font-family:"Cascadia Mono","Consolas",monospace; unicode-bidi:plaintext;
  direction:ltr; text-align:left; }
pre { background:#12212a; color:#e6f0f4; padding:3.5mm 4mm; border-radius:5px;
  font-size:8.8pt; overflow-x:auto; white-space:pre-wrap; word-break:break-word; }
.fix { border:1px solid #dbe2e7; border-inline-start:4px solid #0f4c5c;
  padding:3.5mm 4.5mm; margin:3.5mm 0; break-inside:avoid-page; }
.fix .hd { font-weight:700; margin-bottom:.3em; }
.en-block { direction:ltr; text-align:left; }
.en-block table th, .en-block table td { text-align:left; }
.muted { color:#5d6b74; font-size:9.4pt; }
.receipt { background:#12212a; color:#cfe0e7; padding:5mm; border-radius:5px;
  font-family:"Cascadia Mono",monospace; font-size:8.2pt; direction:ltr;
  text-align:left; word-break:break-all; }
.receipt b { color:#7fd1e8; }
.limits li { margin:.25em 0; font-size:9.8pt; }
.foot { margin-top:8mm; border-top:1px solid #dbe2e7; padding-top:3mm;
  font-size:8.8pt; color:#5d6b74; }
"""

KNOWN_LIMITS_AR = [
    "الأداء مؤشّر ثابت لوزن الصفحة (نظافة وزن الصفحة)، وليس قياس Core Web Vitals ولا تقرير Lighthouse. لا تُجلب بيانات ميدانية.",
    "محلّل robots.txt يطبّق أسبقية Allow/Disallow بأطول تطابق وأحرف البدل */$ بنكهة RFC 9309، لكنه يستهدف دلالة can_fetch(\"/\") للبرامج المتتبَّعة، وليس نسخة مطابقة بايت-ببايت لمحرّك كل زاحف.",
    "الوضع المباشر يكتشف عبر خريطة الموقع أولاً ثم روابط الصفحة الرئيسية، ويفحص عدداً محدوداً من صفحات المنتجات وصفحة تصنيف واحدة. الزحف الشامل خارج النطاق.",
    "كشف المنصّة يعتمد على العلامات؛ متجر بعلامة بيضاء يخفي علاماته يُعامَل كمستضاف ذاتياً.",
    "كشف المحتوى العربي مؤشّر نسبة أحرف: يرصد الصفحات غير العربية في غالبها ولا يقيّم جودة النص.",
    "قوائم برامج الزحف تتغيّر بمرور الوقت؛ تُراجَع قبل كل ارتباط.",
]
KNOWN_LIMITS_EN = [
    "Performance is a static page-weight heuristic (page-weight hygiene), not a Core Web Vitals lab run or a Lighthouse score. No field data is fetched.",
    "The robots parser resolves longest-match Allow/Disallow precedence and */$ wildcards (RFC 9309 flavour) but targets can_fetch(\"/\") semantics for the tracked bots — not a byte-for-byte reimplementation of every crawler's matcher.",
    "Live mode does sitemap-first discovery then homepage links, probing a bounded number of product pages and one category page. Exhaustive crawls are out of scope.",
    "Platform detection is marker-based; a white-labelled storefront that hides its markers is treated as self-hosted.",
    "Arabic-content detection is a character-ratio heuristic. It flags predominantly non-Arabic pages; it does not assess copy quality.",
    "Bot rosters drift over time and are re-checked before every engagement.",
]


def _ev_list(evidence):
    rows = []
    scored = [e for e in evidence if e.get("kind") == "score"]
    info = [e for e in evidence if e.get("kind") != "score"]
    for e in scored:
        cls = "yes" if e.get("ok") else "no"
        mark = "✔" if e.get("ok") else "✘"
        rows.append(f'<li class="{cls}"><bdi>{mark} {E(e["text"])}</bdi></li>')
    for e in info:
        rows.append(f'<li class="muted"><bdi>• {E(e["text"])}</bdi>'
                    f'<span class="tag">لا يؤثر على الدرجة</span></li>')
    return "<ul class='ev'>" + "".join(rows) + "</ul>" if rows else ""


def _probe_status_cell(p):
    if p.get("blocked"):
        return '<span class="sev-med">robots-disallowed</span>'
    st = p.get("status")
    if st == -1:
        return '<span class="sev-high">connection failed</span>'
    if st == 200 and p.get("looks_html") and p["path"] in (
            "/llms.txt", "/robots.txt", "/sitemap.xml", "/.well-known/mcp.json",
            "/.well-known/ai-plugin.json", "/feed.xml", "/sitemap_products_1.xml"):
        return '<span class="sev-med">200 (HTML — soft&#8209;404)</span>'
    cls = "sev-ok" if st == 200 else "sev-crit" if st in (404, 410) else "sev-med"
    return f'<span class="{cls}">{E(st)}</span>'


def render_report(snap, findings, data, agent, rec, label, delay=1.0):
    total = data["total"]
    g_ar, g_en = data["grade_ar"], data["grade"]
    platform = data["platform"]
    excluded = set(data["excluded"])
    blocked = data["blocked_engines"]
    pw = data["page_weight"]
    gen = rec["generated_at"]

    # ---- ordered categories, severity
    cats = []
    for key, weight, ar, en in CATEGORIES:
        f = findings[key]
        sev_ar, sev_en, cls = SEVERITY[f.score]
        cats.append({
            "key": key, "w": weight, "ar": ar, "en": en, "score": f.score,
            "sev_ar": sev_ar, "sev_en": sev_en, "cls": cls,
            "excluded": key in excluded,
            "gap": 0 if key in excluded else weight * (3 - f.score),
        })

    # ---- category table (AR)
    rows_ar = "".join(
        f'<tr><td><bdi>{E(c["ar"])}</bdi>{"<span class=tag>تديرها المنصّة</span>" if c["excluded"] else ""}</td>'
        f'<td>{c["score"]}/3</td><td>{c["w"] if not c["excluded"] else "—"}</td>'
        f'<td class="{c["cls"]}">{E(c["sev_ar"]) if not c["excluded"] else "مُستثنى"}</td></tr>'
        for c in cats)
    rows_en = "".join(
        f'<tr><td>{E(c["en"])}{" (platform-managed)" if c["excluded"] else ""}</td>'
        f'<td>{c["score"]}/3</td><td>{c["w"] if not c["excluded"] else "—"}</td>'
        f'<td class="{c["cls"]}">{E(c["sev_en"]) if not c["excluded"] else "Excluded"}</td></tr>'
        for c in cats)

    # ---- loss statement
    if data.get("robots_status") in ROBOTS_ASSUME_DISALLOW:
        loss_ar = ("تعذّرت قراءة ملف robots.txt أثناء الفحص (خطأ خادم أو فشل اتصال)، ووفق RFC 9309 "
                   "تفترض برامج الزحف الملتزمة المنع الكامل حتى يُقرأ الملف — لذا يبقى وصول "
                   "محرّكات الإجابات غير محسوم وليس مفتوحاً. أصلح توفّر الملف ثم أعد الفحص.")
        loss_en = ("robots.txt could not be read during this audit (server error or connection "
                   "failure). Under RFC 9309 compliant crawlers assume complete disallow until it "
                   "can be read, so answer-engine access is undetermined, not open. Restore "
                   "robots.txt availability and re-run the audit.")
    elif blocked:
        loss_ar = ("محرّكات الإجابات التالية لا تستطيع الوصول إلى المتجر، أي أنّ منتجاتك "
                   "لا تظهر في إجاباتها: <bdi>" + E("، ".join(blocked)) + "</bdi>.")
        loss_en = ("The following answer engines cannot reach this store, so its products "
                   "cannot appear in their answers: " + E(", ".join(blocked)) + ".")
    else:
        loss_ar = ("لا يحجب ملف robots.txt أيّاً من محرّكات الإجابات السبعة المتتبَّعة "
                   "— الوصول مفتوح. الفجوات المتبقّية تتعلّق بقابلية القراءة الآلية لا بالوصول.")
        loss_en = ("robots.txt blocks none of the seven tracked answer engines — access is open. "
                   "The remaining gaps are about machine-readability, not access.")

    # ---- fixes, prioritised by weight x (3 - score)
    fixes_html = []
    for c in sorted(cats, key=lambda x: -x["gap"]):
        if c["gap"] <= 0:
            continue
        for fx in findings[c["key"]].fixes:
            snippet = f'<pre>{E(fx["snippet"])}</pre>' if fx.get("snippet") else ""
            fixes_html.append(
                f'<div class="fix"><div class="hd"><bdi>{E(fx["title_ar"])}</bdi></div>'
                f'<div class="muted"><bdi>{E(c["ar"])} — {E(c["en"])} · '
                f'الأثر الأقصى {c["gap"] / 3:.1f} نقطة من 100 · '
                f'الخطورة {E(c["sev_ar"])}</bdi></div>{snippet}</div>')
    if not fixes_html:
        fixes_html.append('<p>لا توجد إصلاحات مطلوبة ضمن نطاق هذا الفحص.</p>')

    # ---- agent probe table
    probe_rows = "".join(
        f'<tr><td><bdi>{E(p["label_ar"])}</bdi><div class="muted en-block">{E(p["label_en"])}</div></td>'
        f'<td class="en-block"><code>{E(p["path"])}</code></td>'
        f'<td>{_probe_status_cell(p)}</td>'
        f'<td class="en-block muted">{E(p.get("ct", "") or "—")}</td>'
        f'<td class="muted"><bdi>{E(p.get("note_ar") or "—")}</bdi></td></tr>'
        for p in agent["probes"] + agent["checkout"])

    limits_ar = "".join(f"<li>{E(x)}</li>" for x in KNOWN_LIMITS_AR)
    limits_en = "".join(f"<li>{E(x)}</li>" for x in KNOWN_LIMITS_EN)
    inputs_rows = "".join(f"<div><b>{E(k)}</b> = {E(v)}</div>"
                          for k, v in sorted(rec["inputs"].items()))
    plat_ar = (f'<span class="tag">منصّة: {E(platform)}</span>' if platform else "")

    fetched_rows = "".join(
        f'<tr><td class="en-block"><code>{E(u)}</code></td>'
        f'<td>{E(m.get("status"))}</td><td class="en-block muted">{E(m.get("type", "") or "—")}</td></tr>'
        for u, m in sorted(snap.fetched.items()))

    # Section 6 states the throttle actually used, not a hard-coded 1s.
    delay_s = f"{delay:g}"
    delay_ar = "بفاصل ثانية" if delay == 1 else f"بفاصل {delay_s} ثانية"
    return f"""<!doctype html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8">
<title>{E(BRAND_AR)} — {E(label or snap.base_url)}</title>
<style>{CSS}</style></head><body><div class="wrap">

<div class="cover">
  <div class="brand">
    <div>
      <div class="ar">{E(BRAND_AR)}</div>
      <div class="en">{E(ORG)} · {E(BRAND_EN)} — AI Readiness Audit</div>
    </div>
    <div class="gradebox">
      <div class="letter">{E(g_ar)}</div>
      <div class="num" dir="ltr">{total:.1f} / 100 &middot; Grade {E(g_en)}</div>
    </div>
  </div>
  <h1 style="margin-top:6mm;font-size:16pt;"><bdi>{E(label or snap.base_url)}</bdi> {plat_ar}</h1>
  <div class="muted en-block"><code>{E(snap.base_url)}</code> · generated {E(gen)}</div>
</div>

<div class="scope">
  <b>نطاق هذا التقرير.</b> يقيس هذا الفحص <b>جاهزية المتجر لمحرّكات الإجابات بالذكاء
  الاصطناعي</b> — أي قدرة المحرّك على الوصول إلى المتجر وقراءته والاقتباس منه. وهو ليس
  تقرير Lighthouse، ولا قياس Core Web Vitals، ولا مراجعة لجودة النصوص، ولا فحصاً أمنياً.
  <div class="en-block" style="margin-top:2mm;"><b>Scope.</b> This audit measures
  <b>AI answer-surface readiness</b> — whether an answer engine can reach, parse and quote
  this store. It is not a Lighthouse run, not a Core Web Vitals lab, not a copy-quality
  review, and not a security audit.</div>
</div>

<div class="loss">
  <b>بيان الخسارة.</b> <bdi>{loss_ar}</bdi>
  <div class="en-block" style="margin-top:2mm;"><b>Loss statement.</b> {loss_en}</div>
</div>

<section>
<h2>1. جدول الفئات · Category scores</h2>
{"<p class='muted'>هذا المتجر مستضاف على منصّة <bdi>" + E(platform) + "</bdi>. الفئات التي تديرها المنصّة ولا يملك التاجر تغييرها استُثنيت من المقام وأُعيدت موازنة بقيّة الأوزان إلى 100، حتى لا يُحاسَب التاجر على ما لا يتحكّم فيه.</p>" if platform else ""}
<table><thead><tr><th>الفئة</th><th>الدرجة</th><th>الوزن</th><th>الخطورة</th></tr></thead>
<tbody>{rows_ar}</tbody></table>
<div class="en-block">
<table><thead><tr><th>Category</th><th>Score</th><th>Weight</th><th>Severity</th></tr></thead>
<tbody>{rows_en}</tbody></table>
</div>
</section>

<section>
<h2>2. الأدلّة لكل فئة · Evidence</h2>
<p class="muted">الأسطر المسجَّلة أولاً، ثم الأسطر الإعلامية الموسومة «لا يؤثر على الدرجة».
كل درجة قابلة لإعادة البناء من أدلّتها وحدها.</p>
{"".join(f'<h3><bdi>{E(c["ar"])}</bdi> <span class="muted en-block">{E(c["en"])} — {c["score"]}/3</span></h3>{_ev_list([{"ok": e[0], "text": e[1], "kind": (e[2] if len(e) > 2 else "score")} for e in findings[c["key"]].evidence])}' for c in cats)}
</section>

<section>
<h2>3. فحص وصول الوكلاء (إضافي — غير مُحتسَب) · Agent Access Probe</h2>
<p class="muted">قياسات HTTP مباشرة أجريناها على مسارات قياسية يستخدمها الوكلاء الآليون.
<b>هذا القسم لا يدخل في الدرجة</b> ولا يغيّر الإيصال؛ هو دليل تشخيصي إضافي.
كل سطر هنا نتيجة طلب فعلي مع رمز الحالة المُستلَم.
<span class="en-block">Direct HTTP measurements against standard agent-facing paths.
<b>This section is non-scoring</b> and does not affect the receipt; it is supplementary
diagnostic evidence. Every row is a real request with its received status code.</span></p>
<table><thead><tr><th>المسار</th><th>Path</th><th>HTTP</th><th>Content-Type</th><th>ملاحظة</th></tr></thead>
<tbody>{probe_rows}</tbody></table>

<h3>قياسات وزن الصفحة · Page-weight measurements</h3>
<p class="muted">أرقام مقيسة من مصدر الصفحة الرئيسية، تُقدَّم كقياسات لا كدرجة أداء.
<span class="en-block">Measured from the homepage source; presented as measurements, not as a performance score.</span></p>
<table><thead><tr><th>القياس · Measurement</th><th>القيمة · Value</th></tr></thead><tbody>
<tr><td>حجم HTML للصفحة الرئيسية · Homepage HTML bytes</td><td class="en-block">{pw["home_bytes"]:,}</td></tr>
<tr><td>عدد وسوم &lt;script&gt; · script tags</td><td class="en-block">{pw["script_tags"]}</td></tr>
<tr><td>عدد وسوم &lt;img&gt; · img tags</td><td class="en-block">{pw["img_tags"]}</td></tr>
<tr><td>صور بتحميل كسول · loading="lazy"</td><td class="en-block">{pw["lazy_imgs"]}</td></tr>
<tr><td>إشارات WebP/AVIF · modern image refs</td><td class="en-block">{pw["webp_or_avif"]}</td></tr>
</tbody></table>
</section>

<section>
<h2>4. خارطة الإصلاح المرتّبة · Remediation roadmap</h2>
<p class="muted">مرتّبة تنازلياً حسب الأثر = الوزن × (3 − الدرجة). كل إصلاح يحمل مقتطفاً
جاهزاً للّصق. <span class="en-block">Sorted by impact = weight × (3 − score). Each fix ships a paste-ready snippet.</span></p>
{"".join(fixes_html)}
</section>

<section>
<h2>5. حدود معروفة · Known limits</h2>
<ul class="limits">{limits_ar}</ul>
<div class="en-block"><ul class="limits">{limits_en}</ul></div>
</section>

<section>
<h2>6. الطلبات المنفّذة · Requests performed</h2>
<p class="muted">كل طلب أجراه محرّك الفحص، مع رمز الحالة. الزحف يحترم robots.txt
لوكيلنا، {delay_ar} بين الطلبات، دون تسجيل دخول ولا إرسال نماذج.
<span class="en-block">Every request the engine made, with its status code. Crawling honours
robots.txt for our own user-agent, waits {delay_s}s between requests, uses no logins and submits no forms.</span></p>
<table><thead><tr><th>URL</th><th>Status</th><th>Content-Type</th></tr></thead>
<tbody>{fetched_rows}</tbody></table>
</section>

<section>
<h2>7. إيصال التحقّق · Verification receipt</h2>
<p class="muted">يمكن لطرف ثالث إعادة حساب هذا الإيصال من ملف JSON المرفق وحده. أيّ تعديل
على درجة أو سطر دليل أو الطابع الزمني أو الهدف أو أيّ نص مُنزَّل يغيّر الإيصال.
<span class="en-block">A third party can recompute this receipt from the attached JSON export alone.
Any edit to a score, an evidence line, the timestamp, the target, or a fetched body changes it.</span></p>
<div class="receipt">
<div><b>RECEIPT</b>      sha256:{E(rec["receipt"])}</div>
<div><b>PAYLOAD</b>      sha256:{E(rec["payload_sha256"])}</div>
<div><b>GENERATED_AT</b> {E(gen)}</div>
<div><b>TARGET</b>       {E(snap.base_url)}</div>
<div style="margin-top:2mm;"><b>INPUT BODY HASHES</b></div>
{inputs_rows}
<div style="margin-top:2mm;"><b>RECOMPUTE</b></div>
<div>python -m storeguard verify report.json --html report.html</div>
<div>from storeguard import receipt; export = json.load(open("report.json", encoding="utf-8"))</div>
<div>assert receipt.recompute_from_export(export) == export["receipt"]</div>
</div>
</section>

<div class="foot">
{E(ORG)} · {E(BRAND_AR)} / {E(BRAND_EN)} — تقرير جاهزية محرّكات الإجابات.
الأدلّة الواردة أعلاه مقيسة آلياً من صفحات المتجر العامة وقت التوليد المذكور.
هذا التقرير تقييم فنّي وليس شهادة اعتماد.
<div class="en-block">This report is a technical assessment measured automatically from the
store's public pages at the stated generation time. It is not a certification.</div>
</div>

</div></body></html>"""


# --------------------------------------------------------------------------
def find_browser():
    env = os.environ.get("STOREGUARD_BROWSER")
    if env and os.path.isfile(env):
        return env
    pf, pfx86, la = (os.environ.get("ProgramFiles", r"C:\Program Files"),
                     os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
                     os.environ.get("LOCALAPPDATA", ""))
    for c in [
        os.path.join(pf, r"Google\Chrome\Application\chrome.exe"),
        os.path.join(pfx86, r"Google\Chrome\Application\chrome.exe"),
        os.path.join(la, r"Google\Chrome\Application\chrome.exe"),
        os.path.join(pfx86, r"Microsoft\Edge\Application\msedge.exe"),
        os.path.join(pf, r"Microsoft\Edge\Application\msedge.exe"),
        os.path.join(la, r"Microsoft\Edge\Application\msedge.exe"),
    ]:
        if os.path.isfile(c):
            return c
    for n in ("google-chrome", "chromium", "msedge", "chrome"):
        w = shutil.which(n)
        if w:
            return w
    return None


def html_to_pdf(html_path, pdf_path, timeout=120):
    browser = find_browser()
    if not browser:
        return False, "no Chrome/Edge binary found (set STOREGUARD_BROWSER)"
    url = "file:///" + os.path.abspath(html_path).replace("\\", "/")
    profile = os.path.abspath(pdf_path) + ".profile"
    cmd = [browser, "--headless=new", "--disable-gpu", "--no-sandbox",
           f"--user-data-dir={profile}", "--no-first-run", "--no-pdf-header-footer",
           f"--print-to-pdf={os.path.abspath(pdf_path)}", "--virtual-time-budget=8000",
           url]
    if os.path.isfile(pdf_path):
        os.remove(pdf_path)
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        shutil.rmtree(profile, ignore_errors=True)
        return False, "browser timed out"

    # Chrome/Edge flush the PDF slightly AFTER the parent process exits, so the
    # file is often absent or still growing the instant subprocess.run returns.
    # Poll for the file to appear and for its size to stop changing.
    deadline, last, stable = time.monotonic() + 30.0, -1, 0
    while time.monotonic() < deadline:
        if os.path.isfile(pdf_path):
            size = os.path.getsize(pdf_path)
            stable = stable + 1 if (size == last and size > 1000) else 0
            last = size
            if stable >= 2:
                break
        time.sleep(0.4)
    shutil.rmtree(profile, ignore_errors=True)

    if os.path.isfile(pdf_path) and os.path.getsize(pdf_path) > 1000:
        with open(pdf_path, "rb") as fh:                 # verify it really is a PDF
            if fh.read(5) != b"%PDF-":
                return False, "output is not a valid PDF"
        return True, os.path.basename(browser)
    return False, (r.stderr.decode("utf-8", "replace")[-400:] or "no PDF produced")


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="audit_factory",
        description="STEADYWRK Store Guard — one-command bilingual audit fulfilment")
    ap.add_argument("target", help="store URL")
    ap.add_argument("--label", default="", help="store display name")
    ap.add_argument("--outdir", default="out", help="output directory")
    ap.add_argument("--slug", default="", help="output file stem")
    ap.add_argument("--delay", type=float, default=1.0, help="seconds between probe requests")
    ap.add_argument("--no-pdf", action="store_true")
    try:
        a = ap.parse_args(argv)
    except SystemExit:
        return 4
    # NaN, inf, negative or huge values crash time.sleep() mid-audit (1e20 overflows
    # on Linux); a politeness throttle above a minute is never intended.
    if not (math.isfinite(a.delay) and 0 <= a.delay <= MAX_DELAY_S):
        print(f"ERROR: --delay must be between 0 and {MAX_DELAY_S:g} seconds", file=sys.stderr)
        return 4

    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    t0 = time.monotonic()
    target = a.target if a.target.startswith("http") else "https://" + a.target
    slug = a.slug or urlparse(target).netloc.replace(".", "-")
    os.makedirs(a.outdir, exist_ok=True)

    print(f"[1/6] live crawl (robots-respecting, {a.delay}s throttle) : {target}")
    try:
        snap = load_live(target, consent_override=False, contact="v@steadywrk.org", delay=a.delay)
    except UnsafeTargetError as exc:
        print(f"ERROR: unsafe live target refused: {exc}", file=sys.stderr)
        return 4
    if snap.robots_blocked:
        if snap.robots_status in ROBOTS_ASSUME_DISALLOW:
            print(f"ERROR: robots.txt is unreadable ({snap.robots_status}); RFC 9309 "
                  "assume-disallow applies to the homepage too; not auditing", file=sys.stderr)
        else:
            print("ERROR: robots.txt disallows our UA from the homepage; not auditing",
                  file=sys.stderr)
        return 6
    if not snap.home_html:
        print("ERROR: homepage unreachable", file=sys.stderr)
        return 2

    print("[2/6] running 10-category Store Guard rubric")
    findings = run_all(snap)
    platform = getattr(snap, "platform", None)
    exclude = {"llms_txt"} if platform else set()
    cat_scores = {k: f.score for k, f in findings.items()}
    total = total_score(cat_scores, exclude)
    g_ar, g_en = grade_letter(total)
    now = datetime.now(timezone.utc)
    rec = _receipt.build(snap, findings, now)

    print("[3/6] supplemental agent-access probes (non-scoring)")
    agent = run_agent_probes(snap.base_url, snap.robots_txt, delay=a.delay,
                             robots_status=snap.robots_status)

    data = {
        "target": snap.base_url, "mode": snap.mode, "platform": platform,
        "excluded": sorted(exclude), "total": total, "grade": g_en, "grade_ar": g_ar,
        "generated_at": rec["generated_at"], "receipt": rec["receipt"],
        "payload_sha256": rec["payload_sha256"], "inputs": rec["inputs"],
        "fetched": snap.fetched,
        "categories": {
            k: {"score": v.score, "weight_excluded": k in exclude,
                "evidence": [{"ok": e[0], "text": e[1],
                              "kind": (e[2] if len(e) > 2 else "score")} for e in v.evidence],
                "fixes": v.fixes}
            for k, v in findings.items()},
        # supplemental, kept OUT of the receipt payload by construction
        "blocked_engines": blocked_answer_engines(snap.robots_txt),
        "robots_status": snap.robots_status,
        "page_weight": page_weight_facts(snap),
        "agent_probe": agent,
    }

    json_path = os.path.join(a.outdir, f"{slug}.json")
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)

    print("[4/6] verifying receipt recomputes from the JSON export alone")
    verified = _receipt.recompute_from_export(json.load(open(json_path, encoding="utf-8")))
    ok_receipt = (verified == rec["receipt"])
    print(f"      receipt {'VERIFIED' if ok_receipt else 'MISMATCH'} sha256:{rec['receipt'][:24]}…")
    if not ok_receipt:
        print("ERROR: receipt does not recompute — not shipping a report", file=sys.stderr)
        return 5

    print("[5/6] rendering branded bilingual HTML")
    html_path = os.path.join(a.outdir, f"{slug}.html")
    with open(html_path, "w", encoding="utf-8") as fh:
        fh.write(render_report(snap, findings, data, agent, rec, a.label, delay=a.delay))
    with open(json_path, encoding="utf-8") as fh_json, open(html_path, encoding="utf-8") as fh_html:
        checks_ = _receipt.verify_export(json.load(fh_json), fh_html.read())
    bad = [f"{label}: {detail}" for ok, label, detail in checks_ if not ok]
    if bad:
        print("ERROR: deliverable does not verify — not shipping a report: " + "; ".join(bad),
              file=sys.stderr)
        return 5
    print("      deliverable verified (receipt, headline score, grade, HTML footer)")

    pdf_path = os.path.join(a.outdir, f"{slug}.pdf")
    if a.no_pdf:
        print("[6/6] PDF skipped (--no-pdf)")
    else:
        print("[6/6] printing PDF via headless browser")
        ok, info = html_to_pdf(html_path, pdf_path)
        if not ok:
            print(f"ERROR: PDF render failed: {info}", file=sys.stderr)
            return 5
        print(f"      PDF via {info} ({os.path.getsize(pdf_path):,} bytes)")

    dt = time.monotonic() - t0
    plat = f" [{platform}]" if platform else ""
    print(f"\nDONE  {snap.base_url}  →  {total:.1f}/100  grade {g_en}/{g_ar}{plat}"
          f"  in {dt:.1f}s")
    print(f"  HTML {html_path}")
    print(f"  JSON {json_path}")
    if not a.no_pdf:
        print(f"  PDF  {pdf_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
