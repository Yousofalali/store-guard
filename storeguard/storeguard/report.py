# -*- coding: utf-8 -*-
"""Store Guard درع المتجر — Arabic-first RTL HTML report with attestation receipt footer."""
from __future__ import annotations

import html as _h
from datetime import datetime, timezone

from . import receipt as _receipt
from .rubric import CATEGORIES, NAMES_AR, WEIGHTS, ar_count, grade_letter, total_score

CSS = """
:root{--ink:#14202b;--paper:#f7f5f0;--card:#ffffff;--good:#1a7f5c;--bad:#b3452f;--warn:#b07d2a;--accent:#0e4d64;--line:#e3ded4;--muted:#6b7883}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:'Segoe UI',Tahoma,'Noto Kufi Arabic','Noto Sans Arabic',sans-serif;background:var(--paper);color:var(--ink);line-height:1.7;padding:32px 20px}
.wrap{max-width:860px;margin:0 auto}
header{display:flex;justify-content:space-between;align-items:flex-start;border-bottom:3px solid var(--accent);padding-bottom:18px;margin-bottom:26px;gap:12px}
.brand{font-size:26px;font-weight:800;color:var(--accent)}
.brand small{display:block;font-size:12px;font-weight:400;color:#5c6b76;letter-spacing:.14em}
.meta{text-align:left;font-size:12px;color:#5c6b76;direction:ltr;unicode-bidi:plaintext}
.score-hero{display:flex;gap:20px;align-items:center;background:var(--card);border:1px solid var(--line);border-radius:14px;padding:22px;margin-bottom:26px}
.gauge{width:110px;height:110px;border-radius:50%;display:flex;flex-direction:column;align-items:center;justify-content:center;color:#fff;flex:0 0 auto}
.gauge b{font-size:30px}.gauge span{font-size:11px;opacity:.9}
.hero-text h1{font-size:20px;margin-bottom:6px}
.hero-text p{font-size:14px;color:#42525e}
.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px;margin-bottom:26px}
.grid>*{min-width:0}
.cat{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
.cat.excluded{opacity:.85;border-style:dashed}
.cat h3{font-size:14px;display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;gap:8px}
.cat h3 span:first-child{unicode-bidi:plaintext}
.pill{font-size:11px;padding:2px 10px;border-radius:99px;color:#fff;direction:ltr;unicode-bidi:plaintext;white-space:nowrap}
.pill.plat{background:#5c6b76}
.bar{height:6px;background:#eee7da;border-radius:99px;overflow:hidden;margin-bottom:10px}
.bar i{display:block;height:100%}
.ev{font-size:12.5px;color:#3d4c58}
.ev li{list-style:none;padding-inline-start:20px;position:relative;margin-bottom:3px;unicode-bidi:plaintext}
.ev li::before{position:absolute;inset-inline-start:0}
.ev li.ok::before{content:"✓";color:var(--good);font-weight:700}
.ev li.no::before{content:"✗";color:var(--bad);font-weight:700}
.ev li.info::before{content:"ⓘ";color:var(--muted);font-weight:700}
.ev li .tag{font-size:10.5px;color:var(--muted);margin-inline-start:6px;white-space:nowrap}
.fixes{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:22px;margin-bottom:26px}
.fixes h2{font-size:17px;color:var(--accent);margin-bottom:14px}
.fix{border-inline-start:3px solid var(--warn);padding:10px 14px;margin-bottom:12px;background:#fbfaf7;border-radius:0 8px 8px 0}
.fix b{font-size:13.5px;display:block;margin-bottom:6px;unicode-bidi:plaintext}
.fix .cat-tag{font-size:11px;color:#7a6a45;display:block;margin-bottom:4px}
pre{direction:ltr;text-align:left;unicode-bidi:plaintext;background:#132630;color:#d9e6ec;font-size:11px;padding:12px;border-radius:8px;overflow-x:auto;line-height:1.55;font-family:ui-monospace,Consolas,monospace;white-space:pre-wrap}
footer{border-top:1px solid var(--line);padding-top:14px;font-size:11px;color:#6b7883}
.receipt{direction:ltr;text-align:left;unicode-bidi:plaintext;font-family:ui-monospace,Consolas,monospace;font-size:10px;color:#8b969f;word-break:break-all;margin-top:6px}
.note{font-size:12px;background:#eef4f6;border-radius:8px;padding:10px 14px;margin-bottom:26px;color:#2c4a58}
@media (max-width:640px){.grid{grid-template-columns:1fr}.score-hero{flex-wrap:wrap}}
@media print{body{padding:0;background:#fff}.cat,.score-hero,.fixes{break-inside:avoid}}
"""

_INFO_LABEL = "لا يؤثر على الدرجة"


def _color(score3: int) -> str:
    return {0: "#b3452f", 1: "#b07d2a", 2: "#5c8a3a", 3: "#1a7f5c"}[score3]


def _ev_class(ok, kind):
    if kind == "info":
        return "info"
    return "ok" if ok else "no"


def render(snap, findings: dict, store_label: str = "", exclude=None, rec=None) -> str:
    exclude = set(exclude or ())
    cat_scores = {k: f.score for k, f in findings.items()}
    total = total_score(cat_scores, exclude)
    g_ar, g_en = grade_letter(total)
    now = datetime.now(timezone.utc)
    if rec is None:
        rec = _receipt.build(snap, findings, now)
    platform = getattr(snap, "platform", None)

    cards = []
    for key, w, name_ar, _en in CATEGORIES:
        f = findings[key]
        excluded = key in exclude
        pct = int(f.score / 3 * 100)
        ev_items = []
        for e in f.evidence:
            ok, txt, kind = (e + ("score",))[:3] if len(e) == 2 else e
            cls = _ev_class(ok, kind)
            tag = f'<span class="tag">— {_INFO_LABEL}</span>' if kind == "info" else ""
            ev_items.append(f'<li class="{cls}"><bdi>{_h.escape(txt)}</bdi>{tag}</li>')
        ev = "".join(ev_items)
        if excluded:
            pill = f'<span class="pill plat">مُدار من المنصة · مُستثنى</span>'
            bar = ""
        else:
            pill = f'<span class="pill" style="background:{_color(f.score)}">{f.score}/3</span>'
            bar = f'<div class="bar"><i style="width:{pct}%;background:{_color(f.score)}"></i></div>'
        cards.append(
            f'<div class="cat{" excluded" if excluded else ""}"><h3><span>{name_ar}</span>{pill}</h3>'
            f'{bar}<ul class="ev">{ev}</ul></div>'
        )

    fixes_html = []
    order = sorted(findings.values(), key=lambda f: (f.score, -WEIGHTS[f.key]))
    n = 0
    for f in order:
        if f.key in exclude:
            continue  # don't advise on platform-managed categories the merchant can't change
        for fx in f.fixes:
            n += 1
            snip = f"<pre>{_h.escape(fx['snippet'])}</pre>" if fx.get("snippet") else ""
            fixes_html.append(
                f'<div class="fix"><span class="cat-tag">{_h.escape(NAMES_AR[f.key])}</span>'
                f"<b>{n}. {_h.escape(fx['title_ar'])}</b>{snip}</div>"
            )

    verdict_line = {
        "A": "متجرك جاهز لعصر التسوق بالذكاء الاصطناعي — حافظ على الصدارة.",
        "B": "أساس جيد، وثغرات محددة تمنع وكلاء الذكاء الاصطناعي من رؤية متجرك كاملاً.",
        "C": "متجرك شبه غير مرئي لوكلاء التسوق الذكيين — الإصلاحات أدناه تقلب الصورة خلال أيام.",
        "D": "وكلاء الذكاء الاصطناعي لا يستطيعون قراءة متجرك اليوم — وكل منافس جاهز يسبقك في نتائج تلك الوكلاء.",
    }[g_en]

    plat_note = ""
    if platform:
        plat_note = (
            f'<div class="note">هذا المتجر مستضاف على منصة {_h.escape(platform)}. '
            "البنود المُدارة من المنصة (مثل llms.txt) مُستثناة من احتساب الدرجة، "
            "لأن التاجر لا يستطيع تغييرها، وأُعيدت مُعايرة الأوزان تلقائياً.</div>"
        )

    inputs_rows = "".join(
        f"<div>{_h.escape(name)} = sha256:{_h.escape(h)}</div>" for name, h in sorted(rec["inputs"].items())
    )

    return f"""<!DOCTYPE html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>تقرير درع المتجر — {_h.escape(store_label or snap.base_url)}</title><style>{CSS}</style></head>
<body><div class="wrap">
<header>
  <div class="brand">درع المتجر<small>STORE GUARD</small></div>
  <div class="meta"><bdi>{_h.escape(snap.base_url)}</bdi><br>{_h.escape(rec['generated_at'])}</div>
</header>
<div class="score-hero">
  <div class="gauge" style="background:{_color(3 if total >= 85 else 2 if total >= 70 else 1 if total >= 50 else 0)}">
    <b>{total:.0f}</b><span>من 100 · التقدير {g_ar}</span>
  </div>
  <div class="hero-text">
    <h1>جاهزية المتجر للذكاء الاصطناعي: {total:.0f}/100</h1>
    <p>{verdict_line}</p>
  </div>
</div>
<div class="note">هذا الفحص يقيس قابلية متجرك للقراءة والفهم من قبل محركات ووكلاء الذكاء الاصطناعي (ChatGPT، Claude، Perplexity، Google AI) عبر {len(CATEGORIES)} محاور. كل نتيجة أدناه قابلة للتحقق — لا اجتهادات.</div>
{plat_note}<div class="grid">{''.join(cards)}</div>
<div class="fixes"><h2>خطة الإصلاح بالأولوية ({ar_count(n, 'action')})</h2>{''.join(fixes_html) or '<p>لا إصلاحات مطلوبة — متجرك في القمة.</p>'}</div>
<footer>
  تقرير فحص مُوثّق — كل نتيجة أعلاه مربوطة بدليل قابل للتحقق، ورمز التوثيق أدناه يثبت سلامة التقرير (اطّلع على طريقة إعادة الاحتساب في README).
  <div class="receipt">RECEIPT sha256:{rec['receipt']}<br>GENERATED_AT {_h.escape(rec['generated_at'])}<br>TARGET {_h.escape(rec['target'])}<br>{inputs_rows}</div>
</footer>
</div></body></html>"""
