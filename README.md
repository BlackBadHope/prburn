# PRBurn — Live AI-PR Slop, CI Burn & Agent Guardrail Auditor

Zero-dependency, client-side forensic workbench that audits real GitHub pull requests for:

- **Coding-Agent & AI-PR Footprint** (separating AI coding agents from dependency/mirror bots like Dependabot, Renovate, and Mergify)
- **Abandoned / Rejected AI-PR Waste**
- **48-Hour Exact Hunk-Overlap Thrashing Loops** (±5 lines on non-lockfile diffs)
- **Explicit Revert Density**
- **Zombie-Green Unreviewed Merges** (merged PRs with zero non-author human approvals)
- **Transparent Monthly CI + Reviewer Burn ($/mo)** with live-adjustable cost assumptions

Then generates tailored, drop-in guardrails:
1. `.github/workflows/prburn-gate.yml`
2. `scripts/prburn-precommit.sh`
3. XML-escaped Forensic SVG Badge (+ stateless Cloudflare Pages `/api/badge` renderer)
4. Copyable Markdown Report Card for GitHub PRs, Slack, X, or Show HN

## Architecture

- **Zero runtime npm dependencies** (`package.json` ships zero `dependencies` / `devDependencies`).
- **Isomorphic ESM engine:** `public/analyzer.js` and `public/guardrails.js` run identically in Node.js 22+ and modern browsers.
- **Privacy-first client-side scanning:** Live GitHub scans call `https://api.github.com` directly from the visitor's browser. Optional read-only PATs live strictly in JS memory (never `localStorage`, cookies, or any backend).
- **100% Offline Analyzer:** Drag-and-drop or paste GitHub PR JSON exports for zero-egress private-repo analysis.
- **Strict security hardening:** Zero `innerHTML` / `eval` / inline scripts or styles, strict CSP in `public/_headers`, and stateless zero-SSRF Cloudflare Pages Functions in `functions/api/`.

## Local Commands

```bash
# Refresh empirical live benchmarks across 8 active flagship AI repos (requires authenticated `gh` CLI)
npm run collect

# Syntax-check every .js / .mjs file
npm run check

# Run full zero-mock unit, XSS, and Worker security test suite
npm test
```

## Deploying to Cloudflare Pages

```bash
wrangler pages deploy public
```

## License

MIT License — see [LICENSE](./LICENSE).
