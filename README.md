# PRBurn — Live AI-PR Slop, CI Burn & Agent Guardrail Auditor

Zero-dependency, client-side forensic workbench that audits decided GitHub pull requests (`state=closed`, sorted by `created`) for:

- **Coding-Agent & AI-PR Footprint** (excluding dependency/mirror bots such as Dependabot, Renovate, Copybara, and Mergify from scoring, thrash, and burn calculations)
- **Abandoned / Closed-Unmerged PR Waste** (separate reviewer triage weights for coding-agent PRs vs external/human PRs)
- **48-Hour Merged Hunk-Overlap Thrashing Loops** (±5 lines on non-lockfile diffs across merged non-mirror PRs ordered by `merged_at`)
- **Explicit Revert Density**
- **Zombie-Green Unreviewed Merges** (merged non-mirror PRs whose latest decisive review state from every non-author human reviewer is not `APPROVED`; small merged samples `n < 10` are confidence-damped, and `0` merged diffs display `N/A` with remaining weights renormalized)
- **Transparent Observed & Bounded Monthly Burn** (unscaled observed sample waste directly from inspected PRs, plus a 7-day-floor bounded monthly run-rate capped at 4.3× to prevent sub-day burst over-extrapolation)

Then generates tailored, drop-in guardrails:
1. `.github/workflows/prburn-gate.yml` (fail-closed diff budget, paginated 24h loop breaker with 500-PR truncation warning, canonical coding-agent + branch detection, and latest-state human approval gate on both `pull_request` and `pull_request_review` — enforced across all PRs by default)
2. `scripts/prburn-precommit.sh` (strict POSIX sh / POSIX ERE Anti-Theater local pre-commit check — advisory developer ergonomics; always pair with server-side branch-protected `prburn-gate.yml`)
3. Self-reported XML-escaped Forensic SVG Badge (+ self-contained stateless Cloudflare Pages `/api/badge` renderer supporting numeric `0..100` or `slop=na` for unscored repos; stateless query-param badges are self-reported, not server-attested)
4. Copyable Markdown Report Card with strict GitHub PR URL, origin, and GFM autolink sanitization

## Architecture

- **Zero runtime npm dependencies** (`package.json` ships zero `dependencies` / `devDependencies`).
- **Isomorphic ESM engine:** `public/analyzer.js` and `public/guardrails.js` run identically in Node.js 22+ and modern browsers.
- **Privacy-first client-side scanning:** Live GitHub scans call `https://api.github.com` directly from the visitor's browser. Optional read-only PATs live strictly in JS memory (`autocomplete="new-password"`, cleared on `pagehide`/`beforeunload`, never persisted).
- **100% Offline Analyzer:** Drag-and-drop or paste GitHub PR JSON exports for zero-egress private-repo analysis with full-payload retention and strict report allowlisting.
- **Strict security hardening:** Zero `innerHTML` / `eval` / inline scripts or styles, strict CSP in `public/_headers`, and stateless zero-SSRF Cloudflare Pages Functions with `functions/_middleware.js` security headers and `GET`/`HEAD` method enforcement.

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
wrangler pages deploy public
```

## License

MIT License — see [LICENSE](./LICENSE).
