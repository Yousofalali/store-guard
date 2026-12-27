# -*- coding: utf-8 -*-
"""Store Guard — the ten category checks. Each returns Finding(score 0-3, evidence, fixes).

Evidence entries are 3-tuples ``(ok, text, kind)`` where ``kind`` is ``"score"``
(a factor that moves the score; ``ok`` is ``True``/``False``) or ``"info"`` (a
displayed line that does NOT affect the score; ``ok`` may be ``True``/``False``/
``None``). The report labels every ``info`` line "لا يؤثر على الدرجة".
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from .rubric import (
    ANSWER_ENGINES,
    PLATFORM_MARKERS,
    TRAINING_ONLY,
    ar_count,
)
from .robots import RobotsTxt


@dataclass
class Finding:
    key: str
    score: int = 0                                  # 0..3
    evidence: list = field(default_factory=list)    # (ok, text, kind)
    fixes: list = field(default_factory=list)       # {title_ar, snippet}

    def add(self, ok, text):
        """A scored evidence line (contributes to the score)."""
        self.evidence.append((bool(ok), text, "score"))

    def info(self, ok, text):
        """A displayed line that does NOT affect the score."""
        self.evidence.append((ok, text, "info"))


# ------------------------------------------------------------------- HTML utils
def _soup(html: str) -> BeautifulSoup:
    """Parse with lxml; fall back to the stdlib parser if lxml is unavailable."""
    try:
        return BeautifulSoup(html or "", "lxml")
    except Exception:
        return BeautifulSoup(html or "", "html.parser")


def _get_soup(snap, which: str) -> BeautifulSoup:
    """Memoised soup so a page is parsed once, not ~8 times (perf)."""
    attr = f"_soup_{which}"
    cached = getattr(snap, attr, None)
    if cached is not None:
        return cached
    s = _soup(getattr(snap, which, "") or "")
    try:
        setattr(snap, attr, s)
    except Exception:
        pass
    return s


def _iter_ld(data):
    """Flatten a parsed JSON-LD document into a list of entity dicts.

    A bare ``@graph`` container is expanded into its children and NOT re-appended
    (unless it carries its own ``@type``), so the wrapper is not double-counted.
    """
    out = []
    if isinstance(data, list):
        for d in data:
            out.extend(_iter_ld(d))
    elif isinstance(data, dict):
        graph = data.get("@graph")
        if isinstance(graph, list):
            for d in graph:
                out.extend(_iter_ld(d))
            if data.get("@type"):
                out.append(data)
        else:
            out.append(data)
    return out


def _parse_jsonld(soup: BeautifulSoup):
    """Return ``(blocks, parse_errors)``.

    ``type`` is matched case-insensitively and by substring, so
    ``application/ld+json;charset=utf-8`` is not missed. Malformed blocks are
    counted rather than silently dropped, so callers can say "exists but broken".
    """
    blocks, errors = [], 0
    for tag in soup.find_all("script"):
        typ = (tag.get("type") or "").lower()
        if "ld+json" not in typ:
            continue
        raw = tag.string
        if raw is None:
            raw = tag.get_text() or ""
        raw = raw.strip()
        if not raw:
            continue
        try:
            data = json.loads(raw)
        except Exception:
            errors += 1
            continue
        blocks.extend(_iter_ld(data))
    return blocks, errors


def _blocks(snap, which: str):
    """Memoised ``(blocks, errors)`` for a page."""
    attr = f"_blocks_{which}"
    cached = getattr(snap, attr, None)
    if cached is not None:
        return cached
    res = _parse_jsonld(_get_soup(snap, which))
    try:
        setattr(snap, attr, res)
    except Exception:
        pass
    return res


def _types(blocks) -> set:
    t = set()
    for b in blocks:
        if not isinstance(b, dict):
            continue
        ty = b.get("@type")
        if isinstance(ty, str):
            t.add(ty)
        elif isinstance(ty, list):
            t.update(x for x in ty if isinstance(x, str))
    return t


def _select_product_block(blocks):
    """Pick the best Product entity.

    Exact type-set membership (so 'ProductGroup'/'ProductModel' do NOT masquerade
    as 'Product'), preferring a Product that also carries offers. ProductGroup /
    ProductModel are used only as a fallback when no real Product exists.
    """
    products = [b for b in blocks if isinstance(b, dict) and "Product" in _types([b])]
    with_offers = [b for b in products if b.get("offers")]
    if with_offers:
        return with_offers[0]
    if products:
        return products[0]
    fallback = [b for b in blocks if isinstance(b, dict) and ({"ProductGroup", "ProductModel"} & _types([b]))]
    return fallback[0] if fallback else None


def _extract_offer(offers):
    """Normalise an offers value to a single offer dict.

    Handles Offer/AggregateOffer dicts, offer lists (scanned for a priced entry),
    and guards string offers like ``"350 SAR"`` (returns ``{}`` — never crashes).
    """
    if isinstance(offers, dict):
        return offers
    if isinstance(offers, list):
        dict_offers = [o for o in offers if isinstance(o, dict)]
        for o in dict_offers:
            if _offer_price(o):
                return o
        return dict_offers[0] if dict_offers else {}
    return {}


def _offer_price(offer):
    """Price for Offer (price) or AggregateOffer (lowPrice/highPrice)."""
    if not isinstance(offer, dict):
        return None
    return offer.get("price") or offer.get("lowPrice") or offer.get("highPrice")


def _offer_fields_present(offer):
    present = []
    if _offer_price(offer):
        present.append("price")
    if isinstance(offer, dict) and offer.get("priceCurrency"):
        present.append("priceCurrency")
    if isinstance(offer, dict) and offer.get("availability"):
        present.append("availability")
    return present


# ---------------------------------------------------------------- image helpers
def _img_is_lazy(img) -> bool:
    if (img.get("loading") or "").lower() == "lazy":
        return True
    if img.get("data-src") or img.get("data-srcset"):
        return True
    cls = " ".join(img.get("class") or []).lower()
    if "lazyload" in cls or "lazyloaded" in cls or "lazy" in cls:
        return True
    return False


_MODERN_RE = re.compile(r"\.(webp|avif)(?:[?#\s]|$)", re.I)
_MODERN_Q_RE = re.compile(r"[?&](?:format|fm|output)=(webp|avif)", re.I)


def _img_is_modern(img) -> bool:
    cand = " ".join(
        filter(None, [
            img.get("src", ""), img.get("srcset", ""),
            img.get("data-src", ""), img.get("data-srcset", ""),
        ])
    )
    if _MODERN_RE.search(cand) or _MODERN_Q_RE.search(cand):
        return True
    # <picture><source type="image/webp" srcset="..."> — <img> is a void element,
    # so scan the enclosing <picture>, not the (always empty) img children.
    pic = img.find_parent("picture")
    if pic:
        for s in pic.find_all("source"):
            srcset = s.get("srcset", "") or ""
            typ = (s.get("type") or "").lower()
            if _MODERN_RE.search(srcset) or _MODERN_Q_RE.search(srcset) or "webp" in typ or "avif" in typ:
                return True
    return False


# ----------------------------------------------------------------- meta helpers
def _meta_content(soup, key):
    """Case-insensitive meta lookup across both ``name`` and ``property`` (so an
    ``og:*`` tag authored with ``name=`` instead of ``property=`` is not missed)."""
    key = key.lower()
    for m in soup.find_all("meta"):
        who = (m.get("name") or m.get("property") or "").strip().lower()
        if who == key:
            c = m.get("content")
            return c.strip() if isinstance(c, str) else ""
    return None


def _has_link_rel(soup, rel):
    rel = rel.lower()
    for ln in soup.find_all("link"):
        r = ln.get("rel")
        vals = r if isinstance(r, list) else [r or ""]
        if any((v or "").lower() == rel for v in vals):
            return True
    return False


# --------------------------------------------------------------- payment signals
_STRONG_PAY = [
    r"\bapple\s*pay\b", r"\bgoogle\s*pay\b", r"\bsamsung\s*pay\b",
    r"\bstc\s*pay\b", r"stcpay", r"\bmada\b", r"بطاقة\s*مدى", r"مدى\s*(?:pay|كارد)",
    r"تمارا", r"\btamara\b", r"تابي", r"\btabby\b",
    r"\bvisa\b", r"\bmaster\s*card\b", r"ماستر\s*كارد", r"فيزا",
    r"\bpaypal\b", r"\bknet\b",
    r"الدفع\s*عند\s*الاستلام", r"الدفع\s*عند\s*الإستلام", r"الدفع\s*عند\s*التسليم",
    r"cash\s*on\s*delivery", r"\bcod\b",
]


def _payment_signals(text: str) -> set:
    sig = set()
    for pat in _STRONG_PAY:
        if re.search(pat, text, re.I):
            sig.add(pat)
    # A bare "مدى" is ambiguous ("ضمان مدى الحياة"); only count it as a payment
    # signal when it co-occurs with another payment token.
    if sig and re.search(r"مدى", text):
        sig.add("مدى")
    return sig


# ----------------------------------------------------------- platform detection
# Host of every absolute or scheme-relative URL in the markup, including the
# JSON-escaped form (https:\/\/cdn.salla.network\/…). Plain text and e-mail
# addresses (info@abuzid.example) carry no "//" and are not hosts.
_URL_HOST_RE = re.compile(r"(?:\\?/){2}([a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)", re.I)


def detect_platform(snap):
    """Return the managed platform name (سلة/زد) if markers are present, else None.

    Host markers match only a whole hostname or its subdomains, so mazid.sa is not
    zid.sa; see ``PLATFORM_MARKERS``."""
    pages = " ".join([
        getattr(snap, "home_html", "") or "",
        getattr(snap, "product_html", "") or "",
    ]).lower()
    hosts = set(_URL_HOST_RE.findall(pages))
    try:
        hosts.add(urlparse(getattr(snap, "base_url", "") or "").hostname or "")
    except ValueError:
        pass
    hosts = {h.rstrip(".") for h in hosts if h}
    for name, markers in PLATFORM_MARKERS.items():
        if any(h == d or h.endswith("." + d) for h in hosts for d in markers["hosts"]):
            return name
        if any(re.search(r"(?<![a-z0-9])" + re.escape(t) + r"(?![a-z0-9])", pages)
               for t in markers["tokens"]):
            return name
    return None


# ---------------------------------------------------------------- C1 ai_access
def check_ai_access(snap) -> Finding:
    f = Finding("ai_access")
    platform = getattr(snap, "platform", None)
    robots_status = getattr(snap, "robots_status", None)
    rb = snap.robots_txt

    if rb is None:
        if robots_status == "5xx":
            # RFC 9309: on a 5xx robots response, crawlers assume disallow. We can't
            # assess AI access reliably → inconclusive, not a merchant failure.
            f.score = 1
            f.info(None, "تعذّر جلب robots.txt (خطأ خادم 5xx) — تُفترض الحماية مؤقتاً وفق RFC 9309، والنتيجة غير حاسمة")
            return f
        if robots_status == "unreachable":
            # No answer at all (network error, refused redirect, bot challenge) is
            # not "missing": RFC 9309 treats unreachable as assume-disallow too.
            f.score = 1
            f.info(None, "تعذّر الوصول إلى robots.txt (فشل الاتصال أو صفحة تحقّق من البرامج الآلية) — تُفترض الحماية مؤقتاً وفق RFC 9309، والنتيجة غير حاسمة")
            return f
        # No robots.txt at all → crawlable by default, but no explicit welcome / sitemap.
        f.score = 2
        f.add(True, "لا يوجد ملف robots.txt — برامج الزحف مسموحة افتراضياً")
        f.add(False, "لا يوجد إعلان Sitemap داخل robots.txt")
        if not platform:
            f.fixes.append({
                "title_ar": "أضف ملف robots.txt يرحّب ببرامج زحف الذكاء الاصطناعي ويعلن خريطة الموقع",
                "snippet": "User-agent: *\nAllow: /\n\nUser-agent: GPTBot\nAllow: /\n\nUser-agent: ClaudeBot\nAllow: /\n\nUser-agent: PerplexityBot\nAllow: /\n\nSitemap: https://YOURSTORE.com/sitemap.xml",
            })
        if platform:
            f.info(None, f"ملف robots.txt مُدار من منصة {platform}")
        return f

    robots = RobotsTxt.parse(rb)

    # Answer-engines drive the score.
    blocked, allowed = [], []
    for bot in ANSWER_ENGINES:
        (allowed if robots.can_fetch(bot, "/") else blocked).append(bot)

    has_sitemap = bool(robots.sitemaps)
    n_answer = len(ANSWER_ENGINES)
    n_block = len(blocked)
    if n_block == 0:
        f.score = 3 if has_sitemap else 2
    elif n_block == n_answer:
        f.score = 0
    elif n_block <= 2:
        f.score = 2
    else:
        f.score = 1

    if allowed:
        f.add(True, f"محرّكات إجابات مسموحة: {', '.join(allowed)}")
    if blocked:
        f.add(False, f"محرّكات إجابات محجوبة: {', '.join(blocked)} — متجرك غير مرئي لهذه المنصات")
        if not platform:
            f.fixes.append({
                "title_ar": "افتح الوصول لمحرّكات الإجابات المحجوبة (كل محرّك محجوب = منصة ذكاء اصطناعي لا تعرض منتجاتك)",
                "snippet": "\n".join(f"User-agent: {b}\nAllow: /\n" for b in blocked),
            })

    # Training-only crawlers: informational, do NOT affect the score.
    tr_blocked = [b for b in TRAINING_ONLY if not robots.can_fetch(b, "/")]
    tr_allowed = [b for b in TRAINING_ONLY if robots.can_fetch(b, "/")]
    if tr_blocked or tr_allowed:
        f.info(
            None,
            "منصات تدريب النماذج (حجبها اختيار تحريري مشروع ولا يخفي متجرك عن الإجابات): "
            + f"محجوبة {', '.join(tr_blocked) or '—'} · مسموحة {', '.join(tr_allowed) or '—'}",
        )

    # Sitemap in robots. It only moves the score at the no-block boundary (3 vs 2);
    # when answer-engines are blocked the score is set by the blocks, so label the
    # line accordingly to keep evidence/score coherent.
    sm_text = "إعلان Sitemap داخل robots.txt" if has_sitemap else "لا يوجد سطر Sitemap في robots.txt"
    if n_block == 0:
        f.add(has_sitemap, sm_text)
    else:
        f.info(has_sitemap, sm_text)
    if not has_sitemap and not platform:
        f.fixes.append({"title_ar": "أعلن خريطة الموقع في robots.txt", "snippet": "Sitemap: https://YOURSTORE.com/sitemap.xml"})

    # Sitemap file validity (informational — presence in robots is the scored signal).
    sm = snap.sitemap_xml
    if sm:
        n_loc = len(re.findall(r"<loc>", sm, re.I))
        valid = bool(re.search(r"<(urlset|sitemapindex)\b", sm, re.I))
        f.info(valid, f"ملف sitemap.xml صالح ويحوي {ar_count(n_loc, 'link')}" if valid else "ملف sitemap.xml موجود لكنه غير صالح بنيوياً")

    # Partial path restrictions on the '*' group (e.g. /cart) — content still reachable.
    if robots.has_path_restrictions("*"):
        f.info(True, "بعض المسارات محجوبة لعموم الزحف (سلة/دفع مثلاً) — لا يؤثر على وصول المحتوى")

    if platform:
        f.info(None, f"ملف robots.txt مُدار من منصة {platform} — قد لا تستطيع تعديله يدوياً")
    return f


# ---------------------------------------------------------------- C2 product_schema
PRODUCT_FIELDS = ["name", "image", "description", "sku", "brand"]
OFFER_FIELDS = ["price", "priceCurrency", "availability"]


def check_product_schema(snap) -> Finding:
    f = Finding("product_schema")
    used_home = not snap.product_html
    which = "home_html" if used_home else "product_html"
    if used_home:
        if getattr(snap, "mode", "offline") == "live":
            f.info(None, "تعذّر تحديد صفحة منتج في الوضع المباشر — نتيجة هذا المحور غير حاسمة")
        else:
            f.info(False, "لم يتم العثور على صفحة منتج قابلة للفحص — الفحص جرى على الصفحة الرئيسية")

    soup = _get_soup(snap, which)
    blocks, errors = _blocks(snap, which)
    prod = _select_product_block(blocks)

    if prod is None:
        # A product page we could not reach is an ACQUISITION failure, not merchant
        # fault. Scoring it 0 would assert "this store has no product structured
        # data" on evidence we never fetched. Inconclusive ≠ failing: return a mid
        # score, say so explicitly, and offer the fix without claiming the defect.
        if used_home and getattr(snap, "mode", "offline") == "live":
            f.score = 2
            f.info(None, "لم يُفحص هذا المحور: تعذّر الوصول إلى صفحة منتج أثناء الزحف، "
                         "ولم نتحقّق من وجود أو غياب بيانات المنتج المنظّمة")
            f.info(None, "الدرجة هنا محايدة ولا تعني وجود خلل — يلزم إعادة الفحص "
                         "على رابط منتج محدَّد لإصدار حكم")
            f.fixes.append({
                "title_ar": "أعد الفحص على رابط صفحة منتج مباشر للتحقّق من JSON-LD",
                "snippet": "python -m storeguard audit https://YOURSTORE.com --out report.html",
            })
            return f
        if soup.find(attrs={"itemtype": re.compile("schema.org/Product")}):
            f.score = 1
            f.add(True, "توجد بيانات Microdata قديمة للمنتج")
            f.add(False, "لا يوجد JSON-LD من نوع Product — وكلاء التسوق يقرأون JSON-LD أولاً")
        elif errors:
            f.score = 0
            f.add(False, "توجد بيانات JSON-LD لكنها معطوبة (خطأ في الصياغة) — يقرؤها الوكلاء كأنها غير موجودة")
        else:
            f.score = 0
            f.add(False, "لا توجد أي بيانات منظّمة للمنتج (JSON-LD أو Microdata)")
        f.fixes.append({
            "title_ar": "أضف JSON-LD كامل لكل صفحة منتج",
            "snippet": '{\n  "@context": "https://schema.org",\n  "@type": "Product",\n  "name": "اسم المنتج",\n  "image": ["https://.../photo.webp"],\n  "description": "وصف واضح للمنتج",\n  "sku": "SKU-123",\n  "brand": {"@type": "Brand", "name": "علامتك"},\n  "offers": {\n    "@type": "Offer",\n    "price": "199.00",\n    "priceCurrency": "SAR",\n    "availability": "https://schema.org/InStock",\n    "url": "https://.../product/123"\n  }\n}',
        })
        return f

    is_group = "Product" not in _types([prod])
    offers_raw = prod.get("offers")
    offer = _extract_offer(offers_raw)

    have = [k for k in PRODUCT_FIELDS if prod.get(k)]
    have_offer = _offer_fields_present(offer)
    missing = [k for k in PRODUCT_FIELDS if not prod.get(k)] + [k for k in OFFER_FIELDS if k not in have_offer]

    cov = (len(have) + len(have_offer)) / (len(PRODUCT_FIELDS) + len(OFFER_FIELDS))
    f.score = 3 if cov >= 0.9 else 2 if cov >= 0.6 else 1
    n_have = len(have) + len(have_offer)
    n_total = len(PRODUCT_FIELDS) + len(OFFER_FIELDS)
    f.add(True, f"JSON-LD Product موجود — {ar_count(n_have, 'field')} من {n_total}")
    if is_group:
        f.info(True, "نوع البيانات ProductGroup/ProductModel — يُفضَّل وجود Product مستقل لكل صفحة منتج")
    if isinstance(offers_raw, str):
        f.info(False, "بيانات العروض على شكل نص وليست كائن Offer منظّم — أعد صياغتها ككائن")
    elif isinstance(offer, dict) and "AggregateOffer" in str(offer.get("@type", "")):
        f.info(True, "عروض من نوع AggregateOffer — تمّت قراءة السعر من lowPrice")
    if missing:
        f.add(False, f"حقول ناقصة: {', '.join(missing)}")
        f.fixes.append({"title_ar": f"أكمل الحقول الناقصة في JSON-LD: {', '.join(missing)}", "snippet": ""})
    gtin = any(prod.get(k) for k in ("gtin", "gtin8", "gtin12", "gtin13", "gtin14", "mpn"))
    f.add(gtin, "معرّف عالمي للمنتج (GTIN/MPN)" if gtin else "لا يوجد GTIN/MPN — يقلّل الظهور في نتائج التسوق")
    return f


# ---------------------------------------------------------------- C3 llms_txt
def check_llms_txt(snap) -> Finding:
    f = Finding("llms_txt")
    platform = getattr(snap, "platform", None)
    t = snap.llms_txt
    if not t:
        if platform:
            f.score = 0
            f.info(None, f"لا يوجد llms.txt — لكنه مُدار من منصة {platform} ومُستثنى من احتساب الدرجة")
            return f
        f.add(False, "لا يوجد ملف llms.txt — نماذج الذكاء الاصطناعي لا تجد دليلاً منظماً لمتجرك")
        f.fixes.append({
            "title_ar": "أنشئ ملف llms.txt في جذر المتجر",
            "snippet": "# متجرك\n\n> وصف سطر واحد للمتجر وما يبيعه\n\n## المنتجات\n- [التصنيفات الرئيسية](https://YOURSTORE.com/categories)\n- [الأكثر مبيعاً](https://YOURSTORE.com/bestsellers)\n\n## السياسات\n- [الشحن والاسترجاع](https://YOURSTORE.com/policy)\n- [تواصل معنا](https://YOURSTORE.com/contact)",
        })
        return f

    links = len(re.findall(r"\[.+?\]\(.+?\)", t))
    has_title = t.lstrip().startswith("#")
    has_desc = bool(re.search(r"^\s*>\s+.+", t, re.M))
    pts = sum([has_title, has_desc, links >= 5])
    # v0.1 bug: pts==2 mapped to 3/3. Now score tracks the criteria met.
    f.score = max(1, pts)
    f.add(True, f"llms.txt موجود ({ar_count(links, 'link')})")
    f.add(has_title, "عنوان رئيسي (#) في أول الملف" if has_title else "لا يوجد عنوان رئيسي (#) في أول الملف")
    f.add(has_desc, "سطر وصف (blockquote) بعد العنوان" if has_desc else "لا يوجد سطر وصف (blockquote) بعد العنوان")
    f.add(links >= 5, "روابط كافية للتصنيفات والسياسات" if links >= 5 else "عدد الروابط قليل — أضف التصنيفات والسياسات الرئيسية")
    if platform:
        f.info(None, f"llms.txt مُدار من منصة {platform} ومُستثنى من احتساب الدرجة")
    return f


# ---------------------------------------------------------------- C4 org_schema
_ORG_TYPES = {"Organization", "OnlineStore", "LocalBusiness", "Store", "Corporation"}


def _is_org(block):
    ts = _types([block])
    if ts & _ORG_TYPES:
        return True
    # LocalBusiness subtypes (ClothingStore, Restaurant, JewelryStore, …).
    return any(t.endswith("Store") or t.endswith("Business") or t.endswith("Shop") for t in ts)


def check_org_schema(snap) -> Finding:
    f = Finding("org_schema")
    blocks, errors = _blocks(snap, "home_html")
    types = _types(blocks)
    org = next((b for b in blocks if _is_org(b)), None)
    site = "WebSite" in types

    if org is None:
        if errors:
            f.add(False, "توجد بيانات JSON-LD لكنها معطوبة — تعذّرت قراءة هوية المتجر")
        else:
            f.add(False, "لا يوجد JSON-LD لهوية المتجر (Organization/OnlineStore)")
        f.fixes.append({
            "title_ar": "أضف هوية المتجر المنظّمة في الصفحة الرئيسية",
            "snippet": '{\n  "@context": "https://schema.org",\n  "@type": "OnlineStore",\n  "name": "متجرك",\n  "url": "https://YOURSTORE.com",\n  "logo": "https://YOURSTORE.com/logo.png",\n  "sameAs": ["https://instagram.com/yourstore", "https://x.com/yourstore"],\n  "contactPoint": {"@type": "ContactPoint", "telephone": "+966-5X-XXX-XXXX", "contactType": "customer service"}\n}',
        })
        return f

    has_logo = bool(org.get("logo") or org.get("image"))
    pts = sum([
        bool(org.get("name")),
        has_logo,
        bool(org.get("sameAs")),
        bool(org.get("contactPoint")) or bool(org.get("telephone")),
    ])
    f.score = 1 if pts <= 1 else 2 if pts <= 3 else 3
    if site:
        f.score = min(3, f.score + 1)
    f.add(True, f"هوية المتجر موجودة ({pts} من 4 عناصر)")
    f.add(site, "WebSite schema موجود" if site else "أضف WebSite schema مع SearchAction لتفعيل البحث المباشر")
    return f


# ---------------------------------------------------------------- C5 meta_social
def check_meta_social(snap) -> Finding:
    f = Finding("meta_social")
    soup = _get_soup(snap, "home_html")
    title = (soup.title.string or "").strip() if soup.title and soup.title.string else ""
    desc = _meta_content(soup, "description") or ""
    canonical = _has_link_rel(soup, "canonical")
    og = {p: _meta_content(soup, f"og:{p}") is not None for p in ("title", "description", "image")}
    tw = _meta_content(soup, "twitter:card") is not None

    ok_t = 15 <= len(title) <= 70
    ok_d = 50 <= len(desc) <= 160
    og_ok = all(og.values())
    pts = ok_t + ok_d + canonical + og_ok + tw
    f.score = 0 if pts <= 1 else 1 if pts == 2 else 2 if pts in (3, 4) else 3

    f.add(ok_t, f"عنوان الصفحة ({ar_count(len(title), 'char')})" if title else "لا يوجد عنوان للصفحة")
    f.add(ok_d, f"وصف الميتا ({ar_count(len(desc), 'char')})" if desc else "لا يوجد وصف ميتا")
    f.add(canonical, "رابط canonical" if canonical else "لا يوجد رابط canonical")
    f.add(og_ok, "وسوم Open Graph كاملة" if og_ok else f"وسوم OG ناقصة: {', '.join(k for k, v in og.items() if not v) or '—'}")
    f.add(tw, "بطاقة تويتر/X (twitter:card) موجودة" if tw else "لا توجد بطاقة twitter:card")
    if not ok_d:
        f.fixes.append({"title_ar": "اكتب وصف ميتا 50–160 حرفاً يذكر المنتج والقيمة والمدينة/الشحن", "snippet": '<meta name="description" content="متجر ... — شحن سريع لكل السعودية، إرجاع مجاني خلال 14 يوم.">'})
    if not og_ok:
        f.fixes.append({"title_ar": "أكمل وسوم Open Graph", "snippet": '<meta property="og:title" content="...">\n<meta property="og:description" content="...">\n<meta property="og:image" content="https://.../cover.webp">'})
    return f


# ---------------------------------------------------------------- C6 arabic_quality
def check_arabic_quality(snap) -> Finding:
    f = Finding("arabic_quality")
    soup = _get_soup(snap, "home_html")
    html_tag = soup.find("html")
    lang = (html_tag.get("lang") or "").lower() if html_tag else ""
    direction = (html_tag.get("dir") or "").lower() if html_tag else ""
    imgs = soup.find_all("img")
    # An explicit alt="" marks a decorative image and is intentional — not a miss.
    # Only images with NO alt attribute at all are counted as lacking alt text.
    with_alt = [i for i in imgs if i.has_attr("alt")]
    alt_cov = (len(with_alt) / len(imgs)) if imgs else 1.0
    h1 = soup.find("h1") is not None

    text = soup.get_text(" ", strip=True)
    n_ar = len(re.findall(r"[؀-ۿ]", text))
    n_lat = len(re.findall(r"[A-Za-z]", text))
    arabic_ratio = n_ar / (n_ar + n_lat) if (n_ar + n_lat) else 0.0
    arabic_content = arabic_ratio >= 0.4

    lang_ar = "ar" in lang
    rtl = direction == "rtl"
    alt_ok = alt_cov >= 0.7
    pts = sum([lang_ar, rtl, arabic_content, h1, alt_ok])
    f.score = 0 if pts == 0 else 1 if pts <= 2 else 2 if pts <= 4 else 3
    if not arabic_content:
        # Attributes alone (lang=ar dir=rtl) must not earn a top score for a store
        # whose visible content is not actually Arabic.
        f.score = min(f.score, 2)

    f.add(lang_ar, f'lang="{lang or "غير محدد"}"')
    f.add(rtl, f'dir="{direction or "غير محدد"}"')
    f.add(arabic_content, f"نسبة المحتوى العربي: {int(arabic_ratio * 100)}%")
    f.add(h1, "عنوان H1 موجود" if h1 else "لا يوجد H1")
    if imgs:
        f.add(alt_ok, f"نصوص بديلة للصور: {int(alt_cov * 100)}%")
    else:
        f.info(None, "لا توجد صور على الصفحة الرئيسية")
    if not lang_ar or not rtl:
        f.fixes.append({"title_ar": "صرّح باللغة والاتجاه في وسم html", "snippet": '<html lang="ar" dir="rtl">'})
    if imgs and not alt_ok:
        f.fixes.append({"title_ar": "أضف نص alt عربي وصفي لكل صورة منتج", "snippet": '<img src="dress.webp" alt="فستان صيفي قطن — أزرق سماوي">'})
    hreflang = _has_link_rel(soup, "alternate") and soup.find("link", rel="alternate", hreflang=True) is not None
    f.info(hreflang, "hreflang للنسخ اللغوية موجود" if hreflang else "لا يوجد hreflang (اختياري إن كان المتجر ثنائي اللغة)")
    return f


# ---------------------------------------------------------------- C7 policy_trust
POLICY_PATTERNS = [
    ("سياسة الاسترجاع|الاستبدال والاسترجاع|return", "سياسة الاسترجاع"),
    ("الشحن|التوصيل|shipping", "سياسة الشحن"),
    ("اتصل|تواصل|contact", "صفحة التواصل"),
    ("الأسئلة الشائعة|faq", "الأسئلة الشائعة"),
]


def check_policy_trust(snap) -> Finding:
    f = Finding("policy_trust")
    soup = _get_soup(snap, "home_html")
    text_links = " ".join(a.get_text(" ", strip=True) + " " + (a.get("href") or "") for a in soup.find_all("a"))
    found = [name for pat, name in POLICY_PATTERNS if re.search(pat, text_links, re.I)]
    blocks = _blocks(snap, "home_html")[0] + _blocks(snap, "product_html")[0]
    types = _types(blocks)
    faq = "FAQPage" in types
    ret = any("MerchantReturnPolicy" in json.dumps(b, ensure_ascii=False) for b in blocks)

    base = len(found)
    f.score = 0 if base == 0 else 1 if base == 1 else 2 if base <= 3 else 3
    if faq or ret:
        f.score = min(3, f.score + 1)
    f.add(base >= 3, f"روابط سياسات ظاهرة ({base} من 4): {', '.join(found) or 'لا شيء'}")
    f.add(faq, "FAQPage schema موجود" if faq else "لا يوجد FAQPage schema")
    f.add(ret, "MerchantReturnPolicy موجودة" if ret else "لا توجد سياسة إرجاع منظّمة (MerchantReturnPolicy)")
    if base < 4:
        f.fixes.append({"title_ar": "أظهر روابط: الاسترجاع، الشحن، التواصل، والأسئلة الشائعة في تذييل كل صفحة", "snippet": ""})
    if not ret:
        f.fixes.append({"title_ar": "أضف MerchantReturnPolicy داخل offers", "snippet": '"hasMerchantReturnPolicy": {"@type": "MerchantReturnPolicy", "returnPolicyCategory": "https://schema.org/MerchantReturnFiniteReturnWindow", "merchantReturnDays": 14, "returnMethod": "https://schema.org/ReturnByMail", "returnFees": "https://schema.org/FreeReturn"}'})
    return f


# ---------------------------------------------------------------- C8 performance
def check_performance(snap) -> Finding:
    f = Finding("performance")
    html = snap.home_html or ""
    soup = _get_soup(snap, "home_html")
    kb = len(html.encode("utf-8")) / 1024
    imgs = soup.find_all("img")
    lazy = [i for i in imgs if _img_is_lazy(i)]
    modern = [i for i in imgs if _img_is_modern(i)]
    head = soup.find("head")
    scripts = head.find_all("script") if head else []
    # type="module" scripts are deferred by spec — not render-blocking. async/defer
    # are boolean attributes: a valueless <script defer> returns "" from the parser,
    # so test attribute PRESENCE (has_attr), not truthiness of the value.
    blocking = [
        s for s in scripts
        if s.get("src") and not s.has_attr("async") and not s.has_attr("defer")
        and (s.get("type") or "").lower() != "module"
    ]
    inline_css_kb = sum(len((s.string or "").encode("utf-8")) for s in soup.find_all("style")) / 1024

    pts = 0
    pts += kb < 350
    if imgs:
        pts += (len(lazy) / len(imgs) >= 0.5)
        pts += (len(modern) / len(imgs) >= 0.5)
    else:
        pts += 2
    pts += len(blocking) <= 1
    f.score = 0 if pts == 0 else 1 if pts == 1 else 2 if pts in (2, 3) else 3

    f.add(kb < 350, f"حجم HTML: {kb:.0f}KB")
    if imgs:
        f.add(len(lazy) / len(imgs) >= 0.5, f"تحميل كسول للصور: {len(lazy)}/{len(imgs)}")
        f.add(len(modern) / len(imgs) >= 0.5, f"صيغ حديثة (WebP/AVIF): {len(modern)}/{len(imgs)}")
    else:
        f.info(None, "لا توجد صور على الصفحة الرئيسية — لا يُقاس التحميل الكسول أو الصيغ الحديثة")
    f.add(len(blocking) <= 1, f"سكربتات حاجبة في head: {len(blocking)}")
    if len(blocking) > 1:
        f.fixes.append({"title_ar": "أضف defer لكل السكربتات غير الضرورية في head", "snippet": '<script src="app.js" defer></script>'})
    if imgs and len(modern) / len(imgs) < 0.5:
        f.fixes.append({"title_ar": "حوّل صور المنتجات إلى WebP — يقلل الحجم حتى 70%", "snippet": ""})
    f.info(inline_css_kb < 60, f"CSS مضمّن: {inline_css_kb:.0f}KB")
    return f


# ---------------------------------------------------------------- C9 navigation
def check_navigation(snap) -> Finding:
    f = Finding("navigation")
    prod_blocks = _blocks(snap, "product_html")[0]
    home_blocks = _blocks(snap, "home_html")[0]
    coll_blocks = _blocks(snap, "collection_html")[0]
    bc = "BreadcrumbList" in _types(prod_blocks + home_blocks)
    il = "ItemList" in _types(home_blocks + coll_blocks)
    soup = _get_soup(snap, "home_html")
    hrefs = [a.get("href") or "" for a in soup.find_all("a", href=True)]

    def _is_nav(h):
        h = (h or "").strip()
        if not h:
            return False
        return not h.lower().startswith(("#", "javascript:", "mailto:", "tel:"))

    nav = [h for h in hrefs if _is_nav(h)]
    clean = [h for h in nav if "?" not in h]
    clean_ratio = len(clean) / len(nav) if nav else 1.0

    pts = sum([bc, il, clean_ratio >= 0.7])
    f.score = pts
    f.add(bc, "BreadcrumbList موجود" if bc else "لا يوجد BreadcrumbList")
    f.add(il, "ItemList للتصنيفات" if il else "لا يوجد ItemList")
    f.add(clean_ratio >= 0.7, f"روابط تنقّل نظيفة: {int(clean_ratio * 100)}%")
    if not bc:
        f.fixes.append({"title_ar": "أضف BreadcrumbList لكل صفحة منتج", "snippet": '{"@context": "https://schema.org", "@type": "BreadcrumbList", "itemListElement": [{"@type": "ListItem", "position": 1, "name": "الرئيسية", "item": "https://YOURSTORE.com"}, {"@type": "ListItem", "position": 2, "name": "فساتين", "item": "https://YOURSTORE.com/dresses"}, {"@type": "ListItem", "position": 3, "name": "فستان صيفي"}]}'})
    return f


# ---------------------------------------------------------------- C10 agent_ready
def check_agent_ready(snap) -> Finding:
    f = Finding("agent_ready")
    used_home = not snap.product_html
    which = "home_html" if used_home else "product_html"
    if used_home and getattr(snap, "mode", "offline") == "live":
        f.info(None, "تعذّر تحديد صفحة منتج في الوضع المباشر — جاهزية الشراء غير حاسمة")

    blocks = _blocks(snap, which)[0]
    prod = _select_product_block(blocks) or {}
    offer = _extract_offer(prod.get("offers"))
    priced = bool(_offer_price(offer) and offer.get("priceCurrency"))
    stock = bool(offer.get("availability"))

    home = _get_soup(snap, "home_html")
    wa = home.find("a", href=re.compile(r"wa\.me|whatsapp", re.I)) is not None
    tel = home.find("a", href=re.compile(r"^tel:", re.I)) is not None
    pay_text = home.get_text(" ", strip=True)
    pay = len(_payment_signals(pay_text)) >= 1 or home.find("img", alt=re.compile(r"mada|مدى|visa|tamara|tabby|apple\s*pay", re.I)) is not None

    pts = sum([priced, stock, wa or tel, pay])
    f.score = 0 if pts == 0 else 1 if pts == 1 else 2 if pts in (2, 3) else 3
    f.add(priced, "سعر وعملة مقروءان آلياً" if priced else "السعر غير مقروء آلياً — الوكيل لا يستطيع المقارنة أو الشراء")
    f.add(stock, "حالة التوفر معلنة" if stock else "حالة التوفر غير معلنة (InStock/OutOfStock)")
    f.add(wa or tel, "قناة تواصل مباشرة (واتساب/هاتف)" if (wa or tel) else "لا توجد قناة تواصل قابلة للنقر")
    f.add(pay, "وسائل الدفع ظاهرة" if pay else "وسائل الدفع غير ظاهرة (مدى/تمارا/تابي…)")
    if not (wa or tel):
        f.fixes.append({"title_ar": "أضف زر واتساب مباشر", "snippet": '<a href="https://wa.me/9665XXXXXXXX?text=استفسار%20عن%20منتج">تواصل واتساب</a>'})
    return f


ALL_CHECKS = [
    ("ai_access", check_ai_access),
    ("product_schema", check_product_schema),
    ("llms_txt", check_llms_txt),
    ("org_schema", check_org_schema),
    ("meta_social", check_meta_social),
    ("arabic_quality", check_arabic_quality),
    ("policy_trust", check_policy_trust),
    ("performance", check_performance),
    ("navigation", check_navigation),
    ("agent_ready", check_agent_ready),
]


def run_all(snap) -> dict:
    """Run every check with per-check isolation: a crashing check yields a
    score-0 'تعذّر الفحص' finding instead of taking down the whole audit."""
    snap.platform = detect_platform(snap)
    out = {}
    for key, fn in ALL_CHECKS:
        try:
            r = fn(snap)
        except Exception:
            r = Finding(key, 0)
            r.add(False, "تعذّر الفحص — تعذّر تحليل هذا المحور بسبب خطأ داخلي")
        out[key] = r
    return out
