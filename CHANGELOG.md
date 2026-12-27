# Changelog

All notable changes to Store Guard are documented in this file.

## [Unreleased]

### Added

- A stdlib secret-scan gate, `scripts/leak_scan.py`, with a pre-push hook in `.githooks/`
  (`git config core.hooksPath .githooks`). It refuses a push whose commits add a credential and
  prints only path, line, rule and a redacted preview.
- `python -m storeguard verify report.json [--html report.html]`: one-command
  verification of a delivered report. Recomputes the receipt and payload hash,
  and also the headline total, letter grade and excluded-category set, which the
  receipt does not bind, so an edited headline score is caught. With `--html`,
  the footer receipt must match the JSON. Exit `7` when the report does not verify.
- The audit factory runs the same verification on the written JSON and HTML
  before shipping, and the deliverable's receipt section shows the verify command.

## [0.3.0] - 2026-07-26

### Added

- A one-command audit factory pipeline that runs the robots-respecting crawl,
  applies the ten-category rubric, emits supplementary non-scoring probes,
  verifies the receipt, and renders bilingual HTML/PDF deliverables.
- Offline Salla regression fixtures covering sitemap indexes, managed-platform
  product routes, informational `/p/<slug>` pages, and embedded reCAPTCHA.

### Fixed

- Stopped treating the substring `captcha` inside normal reCAPTCHA script/style
  markup as proof of a bot challenge. Real challenge interstitials remain blocked.
- Added one-level sitemap-index traversal so Salla/Zid product sitemaps are
  reached from `/sitemap.xml`.
- Recognised Salla product URLs shaped as `/{lang}/{slug}/p<digits>` and ranked
  them ahead of informational `/p/<slug>` pages such as `/p/about-us`.
- Made an unreachable product page neutral (`2/3`, explicitly not examined)
  instead of asserting a critical structured-data failure from evidence that was
  never fetched.

### Accuracy correction

The pre-fix Salla grades were false. The crawler failures above changed two
validation outcomes from 59.3 to 79.6 and from 61.1 to 74.1; those earlier C
grades must not be reused.
