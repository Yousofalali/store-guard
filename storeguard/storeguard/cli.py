"""Store Guard CLI.

Usage:
  python -m storeguard audit fixtures/badstore --offline --out out/report.html
  python -m storeguard audit https://store.example.com --out report.html   (live mode, operator machine)
  python -m storeguard verify report.json [--html report.html]             (check a delivered report)

Exit codes:
  0  audit completed
  2  could not load homepage (network/DNS/timeout, or empty body)
  3  target unreadable in the requested mode (e.g. fixture dir missing index.html)
  4  bad invocation, or an unsafe live target (non-HTTPS / non-public host)
  6  robots.txt disallows our user-agent from the homepage; nothing was audited
  7  verify: the report does not verify (receipt, headline score, grade or HTML mismatch)
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone

from . import receipt as _receipt
from .checks import run_all
from .crawler import UnsafeTargetError, load_live, load_offline
from .report import render
from .rubric import grade_letter, total_score


def _force_utf8_streams() -> None:
    """Make console output survive non-UTF-8 terminals (e.g. Windows cp1252).

    The Arabic grades and the ``→`` separator in the summary are not encodable
    on legacy code pages and would otherwise crash the whole run at the final
    print — after the reports were already written. Reconfigure to UTF-8 with a
    replacement fallback so the summary degrades gracefully instead of aborting.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (ValueError, OSError):
            pass


def _verify(json_path: str, html_path=None) -> int:
    """Recompute everything a third party can check from the delivered files."""
    try:
        with open(json_path, encoding="utf-8") as fh:
            export = json.load(fh)
        html_text = None
        if html_path:
            with open(html_path, encoding="utf-8") as fh:
                html_text = fh.read()
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        print(f"ERROR: cannot read report: {exc}", file=sys.stderr)
        return 3
    if not isinstance(export, dict):
        print("ERROR: cannot read report: JSON export is not an object", file=sys.stderr)
        return 3
    results = _receipt.verify_export(export, html_text)
    for ok, label, detail in results:
        print(f"  {'OK  ' if ok else 'FAIL'}  {label}: {detail}")
    if all(ok for ok, _, _ in results):
        print(f"VERIFIED  {export.get('target', '')}  {export.get('total')}/100  "
              f"receipt sha256:{export.get('receipt', '')}")
        return 0
    print("NOT VERIFIED — the report was altered after it was issued, or is not a Store Guard export")
    return 7


def main(argv=None) -> int:
    _force_utf8_streams()
    p = argparse.ArgumentParser(prog="storeguard", description="Store Guard درع المتجر — AI-readiness audit for Salla/Zid stores")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("audit", help="run an audit")
    a.add_argument("target", help="store URL (live) or fixture directory (--offline)")
    a.add_argument("--offline", action="store_true", help="treat target as a local fixture directory")
    a.add_argument("--out", default=None, help="write HTML report here")
    a.add_argument("--json", dest="json_out", default=None, help="write findings JSON here")
    a.add_argument("--label", default="", help="store display name for the report header")
    a.add_argument("--consent-override", action="store_true", help="live mode: record operator consent to ignore robots.txt for our own UA")
    v = sub.add_parser("verify", help="verify a JSON export (and optionally its HTML report)")
    v.add_argument("json_path", help="JSON export written by `audit --json`")
    v.add_argument("--html", dest="html_path", default=None, help="HTML report whose footer receipt must match")
    try:
        args = p.parse_args(argv)
    except SystemExit:
        return 4

    if args.cmd == "verify":
        return _verify(args.json_path, args.html_path)

    if args.offline and not os.path.isdir(args.target):
        print(f"ERROR: fixture directory not found: {args.target}", file=sys.stderr)
        return 3

    if args.offline:
        snap = load_offline(args.target)
    else:
        try:
            snap = load_live(args.target, consent_override=args.consent_override)
        except UnsafeTargetError as exc:
            print(f"ERROR: unsafe live target refused: {exc}", file=sys.stderr)
            return 4
        if snap.robots_blocked:
            if snap.robots_status in ("5xx", "unreachable"):
                # Availability, not policy: RFC 9309 assume-disallow for an unreadable file.
                print(f"ERROR: robots.txt is unreadable ({snap.robots_status}); RFC 9309 "
                      "assume-disallow applies to the homepage too; not auditing. Retry "
                      "later, or --consent-override records explicit consent",
                      file=sys.stderr)
            else:
                print("ERROR: robots.txt disallows our user-agent (StoreGuard-Audit) from the "
                      "homepage; not auditing (--consent-override records explicit consent)",
                      file=sys.stderr)
            return 6

    if not snap.home_html:
        if args.offline:
            print(f"ERROR: fixture directory has no readable index.html: {args.target}", file=sys.stderr)
            return 3
        # Distinguish network failure from an empty-but-reachable page using fetched meta.
        meta = snap.fetched.get(args.target if args.target.startswith("http") else "https://" + args.target)
        status = (meta or {}).get("status")
        print(f"ERROR: could not load homepage for target (status={status})", file=sys.stderr)
        return 2

    findings = run_all(snap)
    platform = getattr(snap, "platform", None)
    exclude = {"llms_txt"} if platform else set()
    cat_scores = {k: f.score for k, f in findings.items()}
    total = total_score(cat_scores, exclude)
    g_ar, g_en = grade_letter(total)

    now = datetime.now(timezone.utc)
    rec = _receipt.build(snap, findings, now)   # one receipt shared by HTML + JSON

    if args.out:
        os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(render(snap, findings, store_label=args.label, exclude=exclude, rec=rec))
    if args.json_out:
        os.makedirs(os.path.dirname(args.json_out) or ".", exist_ok=True)
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump({
                "target": snap.base_url,
                "mode": snap.mode,
                "platform": platform,
                "excluded": sorted(exclude),
                "total": total,
                "grade": g_en,
                "grade_ar": g_ar,
                "generated_at": rec["generated_at"],
                "receipt": rec["receipt"],
                "payload_sha256": rec["payload_sha256"],
                "inputs": rec["inputs"],
                "fetched": snap.fetched,
                "categories": {
                    k: {
                        "score": v.score,
                        "weight_excluded": k in exclude,
                        "evidence": [
                            {"ok": e[0], "text": e[1], "kind": (e[2] if len(e) > 2 else "score")}
                            for e in v.evidence
                        ],
                        "fixes": v.fixes,
                    }
                    for k, v in findings.items()
                },
            }, fh, ensure_ascii=False, indent=2)

    plat_str = f" [{platform}]" if platform else ""
    print(f"{snap.base_url}  →  {total:.1f}/100  (grade {g_en}/{g_ar}){plat_str}")
    for k, v in sorted(findings.items(), key=lambda kv: kv[1].score):
        mark = " (مُستثنى)" if k in exclude else ""
        print(f"  {v.score}/3  {k}{mark}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
