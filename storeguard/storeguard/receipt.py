"""Canonical, reproducible attestation receipt.

The v0.1 receipt was unverifiable: the hash mixed in a minute-timestamp that was
then *printed* in a different format, the payload recipe was undocumented, and the
JSON export carried neither the receipt nor the timestamp. This module defines a
single canonical recipe used by BOTH the HTML footer and the JSON export, so a
third party can recompute the receipt from the JSON alone (see README →
"Receipt Verification").

Recipe
------
    payload  = json.dumps(
                   {key: {"score": <int>, "ev": [<evidence text>, ...]} for key},
                   ensure_ascii=False, sort_keys=True)
    inputs   = {name: sha256(body)} for each non-empty fetched body
    material = payload + "\n" + generated_at + "\n" + target + "\n"
               + "".join(f"{name}={hash};" for name, hash in sorted(inputs.items()))
    receipt  = sha256(material)

``generated_at`` is a single ISO-minute string ("%Y-%m-%dT%H:%MZ"); the exact same
string is hashed and displayed, closing the v0.1 format-mismatch gap.
"""
from __future__ import annotations

import hashlib
import json
import re


def sha256(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def iso_minute(dt) -> str:
    return dt.strftime("%Y-%m-%dT%H:%MZ")


def input_hashes(snap) -> dict:
    """sha256 of each fetched body that is present (order-independent)."""
    fields = [
        ("home_html", getattr(snap, "home_html", "")),
        ("product_html", getattr(snap, "product_html", "")),
        ("collection_html", getattr(snap, "collection_html", "")),
        ("robots_txt", getattr(snap, "robots_txt", None)),
        ("llms_txt", getattr(snap, "llms_txt", None)),
        ("sitemap_xml", getattr(snap, "sitemap_xml", None)),
    ]
    out = {}
    for name, val in fields:
        if val:
            out[name] = sha256(val)
    return out


def findings_payload(findings: dict) -> str:
    return json.dumps(
        {k: {"score": f.score, "ev": [e[1] for e in f.evidence]} for k, f in findings.items()},
        ensure_ascii=False,
        sort_keys=True,
    )


def build(snap, findings: dict, generated_at) -> dict:
    ts = iso_minute(generated_at)
    payload = findings_payload(findings)
    inputs = input_hashes(snap)
    inputs_str = "".join(f"{name}={h};" for name, h in sorted(inputs.items()))
    target = getattr(snap, "base_url", "") or ""
    material = payload + "\n" + ts + "\n" + target + "\n" + inputs_str
    return {
        "receipt": sha256(material),
        "generated_at": ts,
        "target": target,
        "payload_sha256": sha256(payload),
        "inputs": inputs,
    }


def recompute_from_export(export: dict) -> str:
    """Recompute the receipt from a StoreGuard JSON export (verification helper).

    Mirrors :func:`build` using only fields present in the export, so it can be run
    by anyone holding the JSON file. Returns the recomputed sha256 hex digest.
    """
    cats = export.get("categories", {})
    payload = json.dumps(
        {k: {"score": v["score"], "ev": [e["text"] for e in v["evidence"]]} for k, v in cats.items()},
        ensure_ascii=False,
        sort_keys=True,
    )
    inputs = export.get("inputs", {})
    inputs_str = "".join(f"{name}={h};" for name, h in sorted(inputs.items()))
    ts = export.get("generated_at", "")
    target = export.get("target", "")
    material = payload + "\n" + ts + "\n" + target + "\n" + inputs_str
    return sha256(material)



def receipt_from_html(html_text: str):
    """Return the ``RECEIPT sha256:<hex>`` digest printed in a report, or None.

    Matches both the engine footer (``RECEIPT sha256:…``) and the audit-factory
    deliverable (``<b>RECEIPT</b>      sha256:…``).
    """
    m = re.search(r"RECEIPT(?:</b>)?\s+sha256:([0-9a-f]{64})", html_text or "")
    return m.group(1) if m else None


def verify_export(export: dict, html_text=None) -> list:
    """Check a StoreGuard JSON export end to end; return a list of (ok, label, detail).

    Beyond the receipt itself this checks the fields the receipt does NOT bind —
    the headline ``total``/``grade`` and the excluded-category set — by recomputing
    them from the bound category scores, so an edited headline number is caught too.
    When ``html_text`` is given, the receipt printed in the HTML footer must match.
    """
    from .rubric import grade_letter, total_score

    results = []
    try:
        recomputed = recompute_from_export(export)
    except (KeyError, TypeError, AttributeError) as exc:
        return [(False, "receipt", f"export is malformed: {exc.__class__.__name__}: {exc}")]
    claimed = export.get("receipt", "")
    results.append((recomputed == claimed, "receipt",
                    f"recomputed {recomputed[:16]}… vs claimed {str(claimed)[:16]}…"))

    cats = export.get("categories", {})
    payload = json.dumps(
        {k: {"score": v["score"], "ev": [e["text"] for e in v["evidence"]]} for k, v in cats.items()},
        ensure_ascii=False, sort_keys=True,
    )
    if "payload_sha256" in export:
        results.append((sha256(payload) == export["payload_sha256"], "payload_sha256",
                        "category scores and evidence match the recorded payload hash"))

    excluded = set(export.get("excluded", []))
    flagged = {k for k, v in cats.items() if v.get("weight_excluded")}
    expected_excl = {"llms_txt"} if export.get("platform") else set()
    results.append((excluded == flagged == expected_excl, "excluded",
                    f"excluded={sorted(excluded)} flagged={sorted(flagged)} "
                    f"expected for platform={export.get('platform')!r}: {sorted(expected_excl)}"))

    total = total_score({k: v["score"] for k, v in cats.items()}, expected_excl)
    results.append((export.get("total") == total, "total",
                    f"recomputed {total} vs claimed {export.get('total')}"))
    g_ar, g_en = grade_letter(total)
    results.append((export.get("grade") == g_en and export.get("grade_ar") == g_ar, "grade",
                    f"recomputed {g_en}/{g_ar} vs claimed {export.get('grade')}/{export.get('grade_ar')}"))

    if html_text is not None:
        printed = receipt_from_html(html_text)
        results.append((printed is not None and printed == claimed, "html_receipt",
                        f"HTML footer prints {(printed or 'no receipt')[:16]}…"))
    return results
