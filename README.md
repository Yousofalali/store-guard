<div align="center">

# Store Guard · درع المتجر

**AI-readiness audits for Arabic e-commerce stores — crawl, grade, receipt.**

[![License: MIT](https://img.shields.io/badge/License-MIT-22c55e.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](https://www.python.org/)
[![Tests: 68 passing](https://img.shields.io/badge/tests-68%20passing-22c55e.svg)](#tests)
[![Version: v0.3.0](https://img.shields.io/badge/version-v0.3.0-0ea5e9.svg)](CHANGELOG.md)

[Live project page](https://yousofalali.github.io/store-guard/) · [Demo report (15/100)](https://yousofalali.github.io/store-guard/demo/badstore-report.html) · [Reference report (100/100)](https://yousofalali.github.io/store-guard/demo/goodstore-report.html) · [Paid-audit one-pager, EN/AR](https://yousofalali.github.io/store-guard/paid-audit/) · **[Get a store audit](https://steadywrk.app/store-guard)**

</div>

---

Store Guard audits an Arabic e-commerce store (Salla/Zid-first) for how well **AI answer engines** can find, read and trust it. It crawls the store, grades it **0–100 across 10 weighted categories**, and produces a sales-ready **Arabic RTL report** with prioritised fixes — plus a **sha256 attestation receipt** that the merchant (or anyone they forward it to) can independently verify.

Built at **SteadyWrk Labs, Aqaba**. Public release **v0.3.0 (27 December 2026)**. Not affiliated with, or endorsed by, Salla or Zid.

> **Want it done for you?** SteadyWrk runs a [free storefront check and a $149 one-time Store Guard Audit](https://steadywrk.app/store-guard) on Salla/Zid stores. Online card checkout is currently closed, so orders are arranged by message (contact form, WhatsApp or hello@steadywrk.app). The engine here stays open source (MIT) and self-hostable; the hosted audit is optional. See the [one-pager (English + Arabic)](https://yousofalali.github.io/store-guard/paid-audit/) for what the paid audit includes and what it does not claim.

> **Status:** This is the v0.3 engine and audit-fulfilment factory, published after an internal adversarial review. It is a static-page heuristic, not a Lighthouse/Core Web Vitals replacement. Read [Known limits](#known-limits-v03) before selling a score.

## What it checks

| Category | Weight | What good looks like |
|---|---:|---|
| `ai_access` | 15 | Answer-engine crawlers are allowed in `robots.txt` |
| `product_schema` | 15 | Product JSON-LD with offers, price, availability and images |
| `llms_txt` | 10 | A real `/llms.txt` (excluded when the platform manages it) |
| `org_schema` | 10 | Organization / Store schema with a real identity |
| `meta_social` | 10 | Titles, descriptions, canonical and Open Graph tags |
| `arabic_quality` | 10 | Predominantly Arabic content with correct `lang`/`dir` |
| `policy_trust` | 10 | Shipping, returns, privacy and contact pages that exist |
| `performance` | 10 | Page-weight hygiene (static heuristic, not lab CWV) |
| `navigation` | 5 | Crawlable links and a reachable product path |
| `agent_ready` | 5 | Agent-facing affordances (feeds, MCP descriptors, checkout paths) |

Grades: **أ ≥ 85 · ب ≥ 70 · ج ≥ 50 · د < 50**.

On a managed platform (Salla/Zid), categories the merchant cannot change (currently `llms_txt`) are **excluded from the denominator** and the remaining weights are renormalised back to /100 — stores are never graded on what they cannot control.

## Quick start

The engine lives in [`storeguard/`](storeguard/). Its full reference is [`storeguard/README.md`](storeguard/README.md).

Prefer not to run Python? Start with the [free storefront check](https://steadywrk.app/store-guard) and ask for the full audit from there.

```bash
cd storeguard
pip install -r requirements.txt      # Python 3.10+; beautifulsoup4, httpx, httpcore; lxml optional

python tests.py                      # 68 adversarial checks, plain asserts; non-zero exit on failure
```

Offline audit against the bundled fixtures:

```bash
python -m storeguard audit fixtures/badstore --offline \
  --out out/badstore-report.html --json out/badstore-report.json --label "متجر تجريبي"   # demo fixture, not a real client

python -m storeguard audit fixtures/goodstore --offline \
  --out out/goodstore-report.html --json out/goodstore-report.json --label "متجر مرجعي"
```

Live audit — run from your own machine, against stores you are engaged to audit:

```bash
python -m storeguard audit https://store.example.com \
  --out report.html --json report.json

# override robots only with recorded consent:
python -m storeguard audit https://store.example.com --consent-override --out report.html
```

Verify any delivered report:

```bash
python -m storeguard verify report.json --html report.html
# OK    receipt: recomputed 9c1e… vs claimed 9c1e…
# OK    html_receipt: HTML footer prints 9c1e…
# VERIFIED  https://store.example.com  79.6/100  receipt sha256:9c1e…
```

Exit codes: `0` completed · `2` homepage unreachable · `3` target unreadable · `4` bad invocation or unsafe live target (non-HTTPS / non-public host) · `6` `robots.txt` disallows our user-agent from the homepage (not audited) · `7` `verify`: the report does not verify.

### Fulfilment factory

[`pipeline/audit_factory.py`](pipeline/audit_factory.py) runs a live audit plus non-scoring Agent Access probes and renders branded bilingual HTML and a print-ready PDF (PDF via headless Chrome/Edge):

```bash
# from the repository root
python pipeline/audit_factory.py https://store.example.com --label "اسم المتجر" --outdir out
# add --no-pdf to skip the PDF render
```

## Repository layout

```text
storeguard/                 # the engine (run commands from this directory)
  storeguard/               #   rubric, robots parser, crawler, checks, receipt, report, CLI
  fixtures/                 #   badstore (15/100), goodstore (100/100), hardening + Salla regressions
  tests.py                  #   68 adversarial checks
  requirements.txt
  README.md                 #   full engine reference (scoring, receipt recipe, limits, ethics)
pipeline/audit_factory.py   # one-command bilingual audit fulfilment (HTML + PDF)
scripts/leak_scan.py        # stdlib secret-scan gate + its tests
.githooks/pre-push          # optional pre-push gate: git config core.hooksPath .githooks
docs/                       # project page + demo reports (GitHub Pages)
CHANGELOG.md
```

## The receipt

Every audit exports a `sha256` receipt that a third party can recompute from the JSON alone. The canonical material is:

```text
payload  = json.dumps({category: {"score": int, "ev": [evidence, ...]}}, ensure_ascii=False, sort_keys=True)
inputs   = {name: sha256(body)} for each non-empty fetched body
material = payload + "\n" + generated_at + "\n" + target + "\n"
           + "".join(f"{name}={hash};" for name, hash in sorted(inputs.items()))
receipt  = sha256(material)
```

`verify` recomputes the receipt **and** the fields the receipt does not bind — the headline `total`, the letter `grade`, and the excluded-category set — so an edited headline score is caught even if the receipt still matches. With `--html`, the receipt printed in the report footer must also match the JSON. Any edit to a score, an evidence line, the timestamp, the target, or a fetched body changes the receipt.

## How scoring works (the honest version)

- **AI access is scored on answer engines only.** Blocking `GPTBot`, `OAI-SearchBot`, `ClaudeBot`, `Claude-User`, `Claude-SearchBot`, `PerplexityBot`, `Perplexity-User` removes you from AI *answer* surfaces and drives the score. Training-only crawlers (`Google-Extended`, `CCBot`, `Bytespider`, `meta-externalagent`, `Applebot-Extended`) are a training-corpus opt-out **not** an answer-visibility switch; they are reported as non-scoring.
- **`robots.txt` is parsed properly** — BOM/comment stripping, grouped and merged user-agent records, longest-match Allow/Disallow precedence per RFC 9309 (ties resolve to Allow), and `Disallow: /*` treated as `Disallow: /`.
- **Every scored factor has an evidence line.** Displayed-but-unscored lines are labelled as such. Mixed-direction lines are wrapped in `<bdi>`; code blocks use `unicode-bidi:plaintext`.
- **No telemetry.** The engine runs locally. It sends no analytics anywhere; live mode sends only the crawl requests to the target store.

## Live-mode ethics

Live mode is for the operator's own machine against stores they are engaged to audit. It identifies itself with a real contact line in the User-Agent, reads `robots.txt` before any other request, honours it for its own user-agent (unless `--consent-override` records explicit consent), waits between requests, stays on the target host, refuses non-HTTPS or non-public targets, and re-validates every redirect hop. It treats a 5xx/unreachable robots response as assume-disallow, caps bodies at 3 MB with a 90 s budget, and detects bot-challenge pages. Do not point it at stores you do not have permission to audit.

## Known limits (v0.3)

- **Performance is a static page-weight heuristic**, not a Core Web Vitals lab run — position it as "page-weight hygiene", not Lighthouse. No live CWV/field data is fetched.
- The robots parser resolves per-path precedence and `*`/`$` wildcards, but is not byte-for-byte every crawler's matcher; it targets `can_fetch("/")` semantics for the tracked bots.
- Live mode does sitemap-first discovery then homepage links, probing a bounded number of product pages and one category page; exhaustive crawls are out of scope.
- Platform detection is marker-based (`cdn.salla.sa`, `salla.network`, `twilight`, `zid.store`, `zidapi`, …); a white-labelled storefront that hides these markers is treated as self-hosted.
- Arabic-content detection is a character-ratio heuristic; it flags predominantly non-Arabic pages but does not assess copy quality.
- Bot rosters and answer-engine tiers reflect the crawler landscape at release time and will drift; they live in `storeguard/rubric.py` for easy updates.
- Scores are an audit heuristic, not legal, compliance or financial advice.

## Tests

```bash
cd storeguard && python tests.py
# 68/68 passed, 0 failed
```

The secret-scan gate's own suite:

```bash
python -m unittest discover -s scripts -p 'test_leak_scan.py'
```

## Secret-scan gate

`python scripts/leak_scan.py` scans every tracked file for credentials and prints `path:line`, the rule and a redacted preview — never the value. Exit `0` means clean, `1` means findings. `--rev A..B` scans every blob the commits in that range add, so a committed-then-deleted secret is still caught. Enable it as a pre-push hook once per clone:

```bash
git config core.hooksPath .githooks
```

It is stdlib Python and needs no install. A reviewed false positive is allowed with `leak-scan: allow` on the same line, or with a path glob in `.leakscan-allow`.

> Note: `scripts/test_leak_scan.py` deliberately contains **fake** generated token-shaped strings to test the scanner. Secret scanners such as gitleaks may flag that test file; the values are synthetic and not credentials.

## License

[MIT](LICENSE) © 2026 Yousof Ahmed Alali / SteadyWrk.

Salla and Zid are trademarks of their respective owners. Store Guard is an independent tool and is not affiliated with, sponsored by, or endorsed by either platform.

## Links

- [Store Guard audit (hosted by SteadyWrk)](https://steadywrk.app/store-guard) — free storefront check, paid full audit
- [SteadyWrk](https://steadywrk.app)
- [Changelog](CHANGELOG.md) · [Engine reference](storeguard/README.md)
