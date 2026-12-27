"""Store Guard درع المتجر — scoring rubric.

Ten categories, each scored 0–3, weighted to a 0–100 total.
Grades: أ (85+), ب (70–84), ج (50–69), د (<50).

When a store is hosted on a managed platform (Salla/Zid) some categories are
outside the merchant's control (e.g. llms.txt). Those keys are passed as
``exclude`` to :func:`total_score`, which drops them from the denominator and
renormalises so the merchant is never graded on what they cannot change.
"""

CATEGORIES = [
    # key, weight, name_ar, name_en
    ("ai_access",      15, "وصول برامج زحف الذكاء الاصطناعي",     "AI crawler access"),
    ("product_schema", 15, "البيانات المنظّمة للمنتجات",          "Product structured data"),
    ("llms_txt",       10, "ملف llms.txt",                        "llms.txt"),
    ("org_schema",     10, "هوية المتجر المنظّمة",                "Store identity schema"),
    ("meta_social",    10, "وسوم الميتا والمشاركة",               "Meta & social tags"),
    ("arabic_quality", 10, "جودة المحتوى العربي",                 "Arabic content quality"),
    ("policy_trust",   10, "صفحات الثقة والسياسات",               "Trust & policy pages"),
    ("performance",    10, "الأداء وسرعة الصفحة",                 "Performance"),
    ("navigation",      5, "بنية التنقّل المنظّمة",               "Navigation schema"),
    ("agent_ready",     5, "جاهزية الشراء عبر الوكلاء",           "Agent checkout readiness"),
]

WEIGHTS = {k: w for k, w, _, _ in CATEGORIES}
NAMES_AR = {k: ar for k, _, ar, _ in CATEGORIES}
NAMES_EN = {k: en for k, _, _, en in CATEGORIES}

# --------------------------------------------------------------- AI bot tiers
# Only answer-engines drive the ai_access score: blocking them removes the store
# from AI answer surfaces (ChatGPT search, Claude, Perplexity, …). Training-only
# crawlers are an opt-out of model *training* corpora, NOT of answer visibility —
# blocking them is a legitimate editorial choice and is reported for information
# only ("لا يؤثر على الدرجة").
ANSWER_ENGINES = [
    "GPTBot", "OAI-SearchBot", "ClaudeBot", "Claude-User",
    "Claude-SearchBot", "PerplexityBot", "Perplexity-User",
]
TRAINING_ONLY = [
    "Google-Extended", "CCBot", "Bytespider", "meta-externalagent",
]
# Recognised but reported for information only (do not move the score) — keeps the
# bot roster current without diluting the answer-engine denominator.
ANSWER_ENGINES_INFO = [
    "Amazonbot", "Meta-ExternalFetcher", "DuckAssistBot", "MistralAI-User",
]
TRAINING_ONLY_INFO = [
    "Applebot-Extended",
]

# Full recognised roster (used only for display / lookups, never for scoring).
AI_BOTS = ANSWER_ENGINES + ANSWER_ENGINES_INFO + TRAINING_ONLY + TRAINING_ONLY_INFO

# Markers that identify a managed storefront platform. When present, llms.txt is
# platform-managed and excluded from the score denominator. "hosts" match on
# hostname boundaries (the host itself or any subdomain: cdn.salla.sa, s.salla.sa,
# media.zid.store, <shop>.zid.store) against the store URL and the URLs its pages
# reference — never as substrings, which labelled self-hosted stores such as
# mazid.sa / yazid.sa as Zid. "tokens" are platform identifiers matched as whole words.
PLATFORM_MARKERS = {
    "سلة": {"hosts": ["salla.sa", "salla.network"], "tokens": ["twilight.salla"]},
    "زد": {"hosts": ["zid.store", "zid.sa"], "tokens": ["zidapi"]},
}


def grade_letter(score: float) -> tuple[str, str]:
    if score >= 85:
        return "أ", "A"
    if score >= 70:
        return "ب", "B"
    if score >= 50:
        return "ج", "C"
    return "د", "D"


def total_score(cat_scores: dict, exclude=None) -> float:
    """cat_scores: {key: 0..3} → weighted 0..100.

    ``exclude`` (iterable of category keys) is dropped from the denominator and
    the remaining weights are renormalised back to /100, so a perfect store still
    scores 100 even when a platform-managed category is excluded.
    """
    exclude = set(exclude or ())
    active = {k: w for k, w in WEIGHTS.items() if k not in exclude}
    denom = sum(active.values()) or 1
    t = 0.0
    for k, w in active.items():
        t += (cat_scores.get(k, 0) / 3.0) * w
    return round(t * (100.0 / denom), 1)


# ------------------------------------------------- Arabic number–noun agreement
# Arabic counted nouns: 1 → singular, 2 → dual, 3–10 → plural (jamʿ),
# 11+ → singular accusative (tamyīz). The v0.1 report used the tamyīz form for
# every count ("3 روابطاً"), which is wrong for 3–10. This helper fixes agreement.
_AR_NOUNS = {
    "link":    ("رابط", "رابطان", "روابط", "رابطاً"),
    "field":   ("حقل", "حقلان", "حقول", "حقلاً"),
    "char":    ("حرف", "حرفان", "أحرف", "حرفاً"),
    "action":  ("إجراء", "إجراءان", "إجراءات", "إجراءً"),
    "element": ("عنصر", "عنصران", "عناصر", "عنصراً"),
    "crawler": ("برنامج زحف", "برنامجا زحف", "برامج زحف", "برنامج زحف"),
}


def ar_count(n, key: str) -> str:
    """Return an Arabic 'count + noun' phrase with correct number agreement."""
    sing, dual, plur, tam = _AR_NOUNS[key]
    n = int(n)
    if n == 0:
        return f"0 {plur}"
    if n == 1:
        return f"{sing} واحد"
    if n == 2:
        return dual
    if 3 <= n <= 10:
        return f"{n} {plur}"
    return f"{n} {tam}"
