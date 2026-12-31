# PRBurn — Live AI-PR Slop, CI Burn & Agent Guardrail Auditor

**Live Workbench (Zero Login):** [https://prburn.pages.dev](https://prburn.pages.dev)

Zero-dependency, client-side forensic workbench that audits decided GitHub pull requests (`state=closed`, sorted by `created`) for AI-agent slop, hunk-overlap thrashing loops, Zombie-Green unreviewed merges, and CI + reviewer burn — then emits drop-in GitHub Actions and local pre-commit guardrails.

## Live Empirical Benchmark (Dec 27, 2026)

Audited **800 decided PRs** across **8 flagship AI-coding repositories** (`658` non-mirror PRs scored, `142` dependency/mirror bots excluded, `174` chronological detailed PR diffs inspected, `2026-12-27T05:08:38Z` snapshot from [`public/benchmarks.json`](./public/benchmarks.json)):

- **Scored / Flagship Repos:** `7 / 8` (`openai/codex` is 100% mirror-bot sync PRs in its recent 100-PR window and is transparently shown as `N/A`)
- **Aggregate Observed Sample Waste (unscaled):** `$4,765` across the inspected closed PRs
- **Aggregate Bounded Monthly Burn (scored cohort):** `$6,868/mo` (sub-7d high-velocity windows capped at `4.286×`)
- **Aggregate Forensics:** `329` closed-unmerged PRs · `38` 48h merged hunk-overlap thrash pairs · `2` explicit reverts · `83/132` Zombie-Green unreviewed merges · avg Slop Index `34/100`

| Repository | Non-Mirror PRs | Window (Scale) | AI / Bot PRs | Abandoned | Reverts | 48h Hunk Thrash | Zombie-Green | Slop Index | Observed Waste | Bounded Burn / mo |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `anomalyco/opencode` | `100/100` | `2.1d` (`4.29×` cap) | `41` (`41.0%`) | `27.0%` | `0` | `24` | `100%` (`25/25`) | `51` (D) | `$882` | `$3,780/mo` |
| `continuedev/continue` | `99/100` | `185.3d` (`0.16×`) | `20` (`20.2%`) | `94.9%` | `0` | `0` | `100%` (`5/5 · low-n`) | `41` (C) | `$1,025` | `$166/mo` |
| `Aider-AI/aider` | `100/100` | `243.4d` (`0.12×`) | `18` (`18.0%`) | `98.0%` | `0` | `0` | `100%` (`2/2 · low-n`) | `35` (C) | `$1,053` | `$130/mo` |
| `OpenHands/OpenHands` | `66/100` | `7.9d` (`3.80×`) | `17` (`25.8%`) | `4.5%` | `0` | `12` | `72%` (`18/25`) | `32` (B) | `$413` | `$1,568/mo` |
| `openclaw/openclaw` | `98/100` | `0.4d` (`4.29×` cap) | `15` (`15.3%`) | `8.2%` | `1` | `0` | `100%` (`25/25`) | `30` (B) | `$168` | `$718/mo` |
| `cline/cline` | `95/100` | `52.4d` (`0.57×`) | `8` (`8.4%`) | `49.5%` | `1` | `2` | `32%` (`8/25`) | `30` (B) | `$696` | `$399/mo` |
| `anthropics/claude-code` | `100/100` | `147.6d` (`0.20×`) | `6` (`6.0%`) | `52.0%` | `0` | `0` | `0%` (`0/25`) | `21` (B) | `$528` | `$107/mo` |
| `openai/codex` | `0/100` (`100` mirrors excl.) | `3.9d` | `0` (`0%`) | `0%` | `0` | `0` | `N/A` (`0/0`) | `N/A` | `$0` | `$0/mo` |

> Every number is a directional estimate live-recalculable in the browser at [https://prburn.pages.dev](https://prburn.pages.dev) using transparent default assumptions: CI `$0.016/min` × `14 min` × `2.4 runs/PR`, reviewer `$115/hr` (`18 min/PR`), and a `2.2×` rework multiplier.

## Methodology & Guardrails

PRBurn measures five concrete forensic signals from decided pull requests:

- **Coding-Agent & AI-PR Footprint (Exact Analyzer/Action Parity):** Separates coding-agent bots/branches/co-author trailers from dependency/mirror bots (Dependabot, Renovate, Copybara, Mergify, etc., which are excluded from scoring, thrash, and burn). `public/analyzer.js` and the generated `.github/workflows/prburn-gate.yml` share the exact same canonical bot-login, dependency/mirror-bot, branch-ref (with repo-identity false-positive guard), and body-attribution regex sources.
- **Abandoned / Closed-Unmerged PR Waste:** Separate reviewer triage weights for coding-agent PRs vs external/human PRs.
- **48-Hour Merged Hunk-Overlap Thrashing Loops:** Exact diff-hunk overlap (`±5` lines) on non-lockfile files across merged non-mirror PRs ordered by `merged_at`.
- **Explicit Revert Density:** Reverts detected in merged/closed non-mirror PR titles.
- **Zombie-Green Unreviewed Merges:** Inspects the most recent merged non-mirror PRs purely chronologically (zero coding-agent/revert selection bias; paginated up to 300 reviews per PR) and flags merges whose latest decisive review state from every non-author human reviewer is not `APPROVED` (small merged samples `n < 10` are confidence-damped `min(1, n/10)`, and `0` merged diffs display `N/A` with remaining weights renormalized).
- **Transparent Observed Waste, Assumptions & Extrapolation Warnings:** Reports exact unscaled observed sample waste alongside a 7-day-floor bounded monthly run-rate capped at `4.286×` (`30 / max(7, raw_window_days)`), with slow `>90d` windows down-scaled honestly up to `3650d`. Every report, Markdown card, and `/api/share` payload explicitly states the cost-model assumptions (`$0.016/min` CI × `14 min` × `2.4 runs/PR`, `$115/hr` / `18 min` review, `2.2×` rework multiplier) and sample size (`n`), and emits explicit low-confidence extrapolation warnings for small samples (`n < 10` non-mirror PRs), short sub-7d windows, or unverified stateless share links.
- **Partial / Incomplete Live Scan Reporting:** Live browser GitHub scans record `scan_completeness` (`complete` vs `partial`) whenever per-PR file/review fetches encounter HTTP `403`/`429` rate limits (or reserve stop), `5xx`/network failures, or 3-page (`300`-item) pagination truncation — surfacing explicit fetched/failed/skipped/truncated counts and warnings in the UI and Markdown report instead of silently undercounting hunk thrash or Zombie-Green merges.

Tailored, drop-in guardrails generated directly in the browser:

1. **`.github/workflows/prburn-gate.yml`** — Fail-closed diff budget, paginated 24h loop breaker (500-PR safety cap with truncation warning), exact bot-login and dependency/mirror-bot classification parity with `public/analyzer.js`, and chronological latest-state human approval gate on both `pull_request` and `pull_request_review` (`ENFORCE_HUMAN_REVIEW_SCOPE="all"` by default).
2. **`scripts/prburn-precommit.sh`** — Strict POSIX `sh` / POSIX ERE Anti-Theater local pre-commit check (advisory developer ergonomics; tracks unified diff headers to preserve leading `+` lines, normalizes CRLF, and detects hyphenated `sk-` keys plus RSA/EC/OPENSSH/PKCS#8 private keys; always pair with server-side branch-protected `prburn-gate.yml`).
3. **Self-Reported Forensic SVG Badge & `/api/share` Metadata** — XML-escaped SVG rendered locally or via stateless Cloudflare Pages `/api/badge` (`slop=0..100` or `slop=na` for unscored repos) and `/api/share` (JSON, HTML OG card, or SVG with optional `n` and `days` params). Every badge, `/api/share` response, and HTML preview carries visible `self-reported` labeling and estimate disclaimers (stateless query parameters are not server-attested against GitHub).
4. **Copyable Markdown Report Card** — Explicitly labeled `(self-reported)` with client-side estimate assumptions, sample-size/small-sample extrapolation warnings, partial-scan notices when applicable, and strict GitHub PR URL, canonical origin, and GFM autolink sanitization.

## Managed Control Plane & Paid Plans

Start free with the live browser X-Ray or upgrade to continuous multi-repo enforcement via Integrity Harness Cloud (powered by live Creem checkout):

| Plan | Price | Scope | Link |
|---|---:|---|---|
| **PRBurn Local X-Ray** | `$0` forever | Instant client-side GitHub X-Ray, offline JSON analyzer, downloadable CI + pre-commit guardrails | [Run Live Scan](https://prburn.pages.dev/#scanner) |
| **Integrity Harness Cloud — Pro** | `$49/mo` | Continuous multi-repo PR slop & hunk-thrash circuit breakers, Zombie-Green enforcement, weekly burn telemetry | [Start Pro ($49/mo)](https://www.creem.io/product/prod_5bmtq9jfGJRYYdafSPO0N3) |
| **Integrity Harness Cloud — Team** | `$249/mo` | Org-wide agent governance across Claude Code, Codex, Cursor & CI bots, spend caps, compliance receipts | [Start Team ($249/mo)](https://www.creem.io/product/prod_4Wxomxb6RNjMzwblxKPkNe) |
| **5-Day AI Slop Audit (+30d Team)** | `$1,500` one-time | Fixed-scope 90-day repo forensics + custom guardrail PR + 30 days of Team (100% refund if zero waste found) | [Book 5-Day Audit ($1,500)](https://www.creem.io/product/prod_22iLsWuuHUdHmTNwYABzs5) |

## Architecture & Security

- **Zero runtime npm dependencies** (`package.json` ships zero `dependencies` / `devDependencies`).
- **Isomorphic ESM engine:** `public/analyzer.js` and `public/guardrails.js` run identically in Node.js 20+ (`engines.node: ">=20.0.0"`) and modern browsers.
- **Privacy-first client-side scanning:** Live GitHub scans call `https://api.github.com` directly from the visitor's browser. Optional read-only PATs live strictly in JS memory (`autocomplete="new-password"`, cleared on `pagehide`/`beforeunload`, never persisted).
- **100% Offline Analyzer:** Drag-and-drop or paste GitHub PR JSON exports for zero-egress private-repo analysis with full-payload retention, 2,000-PR DoS cap, pairwise hunk cap, strict ISO-8601 date normalization, and report allowlisting.
- **Strict security hardening:** Zero `innerHTML` / `eval` / inline scripts or styles, strict CSP in `public/_headers`, and stateless zero-SSRF Cloudflare Pages Functions with `functions/_middleware.js` security headers and `GET`/`HEAD` method enforcement.
- **Automated CI verification (`.github/workflows/ci.yml`):** Cross-platform `ubuntu-latest` / `windows-latest` matrix on Node.js 20 & 22 (`npm run check` + `npm test`), isolated Playwright Chromium browser E2E (`tests/browser_e2e.mjs` verifying live demo-scan rendering, zero console/page errors, and strict CSP enforcement while keeping the repo zero-dependency), and `actionlint` validation of both repository workflows and generated `prburn-gate.yml` variants (including hostile-metadata injection cases).

## Local Commands

```bash
# Refresh empirical live benchmarks across 8 active flagship AI repos (requires authenticated `gh` CLI)
npm run collect

# Syntax-check every .js / .mjs file
npm run check

# Run full zero-mock unit, XSS, math, and Worker security test suite
npm test
```

## Deploying to Cloudflare Pages

```bash
wrangler pages deploy public --project-name prburn --branch main
```

## License

MIT License — see [LICENSE](./LICENSE).
