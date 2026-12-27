# Store Guard درع المتجر — v0.3

AI-readiness audit engine for Arabic e-commerce stores (Salla/Zid-first). Crawls a store, grades it 0–100 across 10 weighted categories, and emits a sales-grade Arabic RTL report with prioritized fixes and a reproducible attestation receipt.

**STEADYWRK Labs · Aqaba. v0.3 — Salla-compatible engine and audit factory.**

## Categories (0–3 each, weighted /100)
ai_access 15 · product_schema 15 · llms_txt 10 · org_schema 10 · meta_social 10 · arabic_quality 10 · policy_trust 10 · performance 10 · navigation 5 · agent_ready 5. Grades: أ ≥85 · ب ≥70 · ج ≥50 · د <50.

On a managed platform (Salla/Zid) the platform-managed categories a merchant cannot change (currently `llms_txt`) are **excluded from the denominator and the remaining weights are renormalised back to /100**, so merchants are never graded on what they cannot control.

## Run
```bash
pip install -r requirements.txt   # Python 3.10+ (verified on 3.10, 3.13 and 3.14); beautifulsoup4, httpx; lxml optional — falls back to html.parser

# Offline (fixtures / saved HTML dir with index.html, product.html, robots.txt, llms.txt, sitemap.xml)
python -m storeguard audit fixtures/badstore --offline --out out/report.html --json out/report.json --label "متجر العميل"

# Live (run from YOUR machine, against stores you're engaged to audit)
python -m storeguard audit https://store.example.com --out report.html --json report.json
# live mode honours the target's robots.txt for our own UA; to override with recorded consent:
python -m storeguard audit https://store.example.com --consent-override --out report.html
```
Exit codes: `0` completed · `2` homepage unreachable (network) · `3` target unreadable in the requested mode · `4` bad invocation, or an unsafe live target (non-HTTPS / non-public host) · `6` robots.txt disallows our user-agent from the homepage (not audited) · `7` `verify`: the report does not verify.

## Tests
```bash
python3 tests.py     # 68 adversarial checks, plain asserts, no pytest; non-zero exit on failure
```

## Secret-scan gate

`python scripts/leak_scan.py` scans every tracked file for credentials and prints `path:line`, the rule and a redacted
preview, never the value. Exit 0 means clean and 1 means findings. `--rev origin/main..HEAD` scans every blob the
commits in that range add, so a secret that was committed and then deleted is still caught. To make it the push gate, run this once per clone:

    git config core.hooksPath .githooks

After that, `git push` is refused whenever the commits it would send add a secret.

It is stdlib Python, so it needs no install on Windows or Linux. A reviewed false positive is allowed with
`leak-scan: allow` on the same line, or with a path glob in `.leakscan-allow`. Tests: `python3 -m unittest discover -s scripts -p 'test_leak_scan.py'` from the repo root.
Run the scanner from the repo root too.

## How scoring works (the honest version)
- **AI access is scored on answer-engines only.** Blocking `GPTBot`, `OAI-SearchBot`, `ClaudeBot`, `Claude-User`, `Claude-SearchBot`, `PerplexityBot`, `Perplexity-User` removes you from AI *answer* surfaces and drives the score. Training-only crawlers (`Google-Extended`, `CCBot`, `Bytespider`, `meta-externalagent`, `Applebot-Extended`) are a training-corpus opt-out, **not** an answer-visibility switch — they are reported "لا يؤثر على الدرجة".
- **robots.txt** is parsed by a real line-based parser (`storeguard/robots.py`): BOM/comment stripping, grouped and merged user-agent records, longest-match Allow/Disallow precedence per RFC 9309 (ties resolve to Allow), and `Disallow: /*` treated as `Disallow: /`.
- Every scored factor has an evidence line; every displayed-but-unscored line is labelled "لا يؤثر على الدرجة". Mixed-direction lines are wrapped in `<bdi>` and code blocks use `unicode-bidi:plaintext`.

## Receipt Verification
Every report and JSON export carries a `sha256` receipt that a third party can recompute from the JSON export alone. The recipe (also implemented in `storeguard/receipt.py`):

```
payload  = json.dumps(
               {key: {"score": <int>, "ev": [<evidence text>, ...]} for each category},
               ensure_ascii=False, sort_keys=True)
inputs   = {name: sha256(body)} for each non-empty fetched body
           (home_html, product_html, collection_html, robots_txt, llms_txt, sitemap_xml)
material = payload + "\n" + generated_at + "\n" + target + "\n"
           + "".join(f"{name}={hash};" for name, hash in sorted(inputs.items()))
receipt  = sha256(material)          # hex digest printed as RECEIPT sha256:… in the footer
```

`generated_at` is a single ISO-minute string (`%Y-%m-%dT%H:%MZ`); the exact same string is hashed and displayed. The HTML footer prints `RECEIPT`, `GENERATED_AT`, `TARGET`, and every input body hash; the JSON export carries `receipt`, `generated_at`, `payload_sha256`, and `inputs`.

Verify a delivered report in one command (the merchant, or anyone they forward it to, can run this):
```bash
python -m storeguard verify report.json --html report.html
#   OK    receipt: recomputed 9c1e… vs claimed 9c1e…
#   OK    payload_sha256 · excluded · total · grade · html_receipt
# VERIFIED  https://store.example.com  79.6/100  receipt sha256:9c1e…
```
Beyond the receipt, `verify` recomputes the fields the receipt does **not** bind — the headline `total`, the letter `grade`, and the excluded-category set — from the bound category scores, so an edited headline number (e.g. `"total": 99`) is caught even though the receipt still matches. With `--html`, the receipt printed in the report footer must match the JSON. Exit `0` verified · `7` not verified · `3` unreadable file. The audit factory runs the same check on every deliverable before it ships.

Or from Python:
```python
import json
from storeguard import receipt
export = json.load(open("report.json", encoding="utf-8"))
assert receipt.recompute_from_export(export) == export["receipt"]   # tamper-evident
```
Any edit to a score, an evidence line, the timestamp, the target, or a fetched body changes the receipt.

## Repo layout
```
storeguard/rubric.py    # categories, weights, grading, bot tiers, Arabic plural helper, renormalisation
storeguard/robots.py    # RFC-9309-flavour robots.txt parser
storeguard/crawler.py   # offline (encoding-tolerant) + live (robots-respecting) snapshot acquisition
storeguard/checks.py    # the 10 checks (evidence + Arabic fixes with code snippets)
storeguard/receipt.py   # canonical, reproducible attestation receipt
storeguard/report.py    # Arabic RTL HTML report
storeguard/cli.py       # CLI
fixtures/               # badstore (15/100 demo) + goodstore (100/100 reference)
fixtures/hardening/     # adversarial fixtures (robots edge cases, XSS, ProductGroup, AggregateOffer, cp1256, Salla-sim)
fixtures/regression/    # Salla sitemap-index, product-route, and reCAPTCHA regressions
tests.py                # runnable adversarial test suite
requirements.txt        # runtime dependencies (pip install -r requirements.txt)
```

## Live-mode ethics
Live mode is for the operator's own machine against stores they are engaged to audit. It identifies itself with a real contact line in the UA, honours the target's `robots.txt` for its own user-agent (unless `--consent-override` records explicit consent) — it reads `robots.txt` before any other request, matches rules against path plus query, gates the homepage, `/sitemap.xml` and `/llms.txt` like every other URL, and does not audit a store that disallows its homepage (exit `6`) — waits 1s between requests, stays on the target host, refuses non-HTTPS / non-public (loopback, private, link-local) targets and re-validates every redirect hop, rebases onto the final host after redirects, rejects HTML bodies served at `/robots.txt`/`/llms.txt`/`/sitemap.xml` (SPA soft-404s), treats a 5xx or unreachable robots response as assume-disallow per RFC 9309, detects bot-challenge pages, and caps bodies at 3 MB with a 90s total budget.

## Known limits (v0.3)
- **Performance is a static page-weight heuristic**, not a Core Web Vitals lab run — position it as "page-weight hygiene," not Lighthouse. No live CWV/field data is fetched.
- The robots parser resolves per-path Allow/Disallow precedence and `*`/`$` wildcards, but is not a byte-for-byte reimplementation of every crawler's matcher; it targets `can_fetch("/")` semantics for the tracked bots.
- Live mode does sitemap-first discovery then homepage links, probing a bounded number of product pages and one category page; exhaustive crawls are out of scope.
- Platform detection is marker-based (`cdn.salla.sa`, `salla.network`, `twilight`, `zid.store`, `zidapi`, …); a white-labelled storefront that hides these markers will be treated as self-hosted.
- Arabic-content detection uses a character-ratio heuristic; it flags predominantly non-Arabic pages but does not assess copy quality.
- Bot rosters and answer-engine tiers reflect the crawler landscape as of this release and will drift; they live in `storeguard/rubric.py` for easy updates.
