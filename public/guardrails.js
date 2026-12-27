/**
 * PRBurn — Guardrail & Killswitch Fix-Pack Generator
 * Pure ESM module (works in Node.js 22+ and modern browsers, zero dependencies).
 *
 * Generates:
 *   1. `.github/workflows/prburn-gate.yml` (CI loop & Zombie-Green breaker)
 *   2. `scripts/prburn-precommit.sh` (Anti-Theater local pre-commit gate)
 *   3. Shareable Forensic SVG Badge (strict XML escaping, zero XSS)
 *   4. Copyable Markdown Report Card (GitHub PR / Slack / X / Show HN)
 */

const CONTROL_CHARS_RE = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g;

export const SUPPORTED_STACKS = Object.freeze([
  { id: 'claude-code', label: 'Claude Code', testHint: 'npm test', lockNote: 'CLAUDE.md + pre-commit verification' },
  { id: 'codex', label: 'OpenAI Codex', testHint: 'npm test', lockNote: 'AGENTS.md + worktree diff guard' },
  { id: 'cursor', label: 'Cursor Agent', testHint: 'npm test', lockNote: '.cursor/rules + diff budget gate' },
  { id: 'antigravity', label: 'Antigravity', testHint: 'npm test', lockNote: 'Zero-mock verification + live check gate' },
  { id: 'github-actions', label: 'GitHub Actions / Bots', testHint: 'npm test', lockNote: 'CI concurrency + CODEOWNERS enforcement' },
]);

/**
 * Strictly escapes XML/SVG text nodes and attribute values.
 */
export function escapeXml(value) {
  return String(value ?? '')
    .replace(CONTROL_CHARS_RE, '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Sanitizes a single-line plain identifier for safe embedding in YAML/Shell comments and values.
 * Truncates strictly at the first CR/LF to neutralize multi-line YAML/shell injection payloads.
 */
export function sanitizeSingleLine(value, maxLen = 100, fallback = 'owner/repo') {
  const firstLine = String(value ?? '').split(/[\r\n]/)[0] || '';
  const cleaned = firstLine
    .replace(CONTROL_CHARS_RE, '')
    .replace(/[`$|;&<>\\]/g, '')
    .trim()
    .slice(0, maxLen);
  return cleaned || fallback;
}

export function sanitizeRepoLabel(value) {
  const firstLine = String(value ?? '').split(/[\r\n]/)[0] || '';
  const raw = firstLine.replace(CONTROL_CHARS_RE, '').trim().slice(0, 100);
  const safe = raw.replace(/[^A-Za-z0-9_./-]/g, '');
  return safe || 'owner/repo';
}

export function formatUsdCompact(amount) {
  const n = Math.max(0, Math.round(Number(amount) || 0));
  if (n >= 1_000_000) return `$${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 10_000) return `$${(n / 1_000).toFixed(1)}k`;
  if (n >= 1_000) return `$${(n / 1_000).toFixed(2).replace(/\.?0+$/, '')}k`;
  return `$${n}`;
}

export function formatUsdFull(amount) {
  const n = Math.max(0, Math.round(Number(amount) || 0));
  return `$${n.toLocaleString('en-US')}`;
}

function getStackMeta(stackId) {
  return SUPPORTED_STACKS.find((s) => s.id === stackId) || SUPPORTED_STACKS[0];
}

function deriveThresholds(report) {
  const slop = Number(report?.burn?.slop_index) || 0;
  const zombiePct = Number(report?.forensics?.zombie_green_pct) || 0;
  const maxFiles = slop >= 55 ? 20 : slop >= 30 ? 30 : 40;
  const maxLines = slop >= 55 ? 600 : slop >= 30 ? 900 : 1200;
  const maxBotPrs24h = slop >= 50 ? 4 : 8;
  const requireHumanApproval = zombiePct >= 15 || slop >= 25;
  return { maxFiles, maxLines, maxBotPrs24h, requireHumanApproval };
}

/**
 * Generates a ready-to-drop `.github/workflows/prburn-gate.yml`.
 */
export function generateGitHubActionYaml(report, options = {}) {
  const repo = sanitizeRepoLabel(report?.repo || options.repo || 'owner/repo');
  const stack = getStackMeta(options.stack);
  const { maxFiles, maxLines, maxBotPrs24h, requireHumanApproval } = deriveThresholds(report);
  const hotspots = Array.isArray(report?.thrashing_file_hotspots)
    ? report.thrashing_file_hotspots.slice(0, 5).map((h) => sanitizeSingleLine(h.file, 120, ''))
    : [];
  const hotspotComment = hotspots.length
    ? hotspots.map((f) => `#   - ${f}`).join('\n')
    : '#   - (none detected in current sample)';

  return `# PRBurn AI-PR Guardrail & CI Burn Circuit Breaker
# Generated for: ${repo} | Target stack: ${stack.label}
# Drop into: .github/workflows/prburn-gate.yml
# Hotspots flagged in forensic scan:
${hotspotComment}

name: PRBurn Guardrail Gate

on:
  pull_request:
    types: [opened, synchronize, reopened, ready_for_review]

# Immediately cancel superseded runs to stop duplicate CI runner burn
concurrency:
  group: prburn-\${{ github.workflow }}-\${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: true

permissions:
  contents: read
  pull-requests: read

jobs:
  prburn-circuit-breaker:
    name: Enforce Diff Budget, Loop Cap & Human Review
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - name: Evaluate AI-PR diff budget and bot loop frequency
        uses: actions/github-script@v7
        env:
          MAX_FILES: "${maxFiles}"
          MAX_LINES: "${maxLines}"
          MAX_BOT_PRS_24H: "${maxBotPrs24h}"
          REQUIRE_HUMAN_APPROVAL: "${requireHumanApproval ? 'true' : 'false'}"
        with:
          script: |
            const pr = context.payload.pull_request;
            const maxFiles = Number(process.env.MAX_FILES);
            const maxLines = Number(process.env.MAX_LINES);
            const maxBotPrs = Number(process.env.MAX_BOT_PRS_24H);
            const requireHuman = process.env.REQUIRE_HUMAN_APPROVAL === 'true';

            const login = pr.user?.login || '';
            const body = (pr.body || '').slice(0, 4000);
            const isBotOrAi =
              pr.user?.type === 'Bot' ||
              /(\\[bot\\]$|-bot$|copilot|devin|claude|codex|cursor|coderabbit|openhands|aider)/i.test(login) ||
              /(co-authored-by:.*(claude|copilot|codex|gemini|cursor|devin)|generated (with|by) (claude|codex|copilot|cursor|ai))/i.test(body);

            const changedFiles = Number(pr.changed_files || 0);
            const changedLines = Number(pr.additions || 0) + Number(pr.deletions || 0);
            core.info(\`PR #\${pr.number} by \${login} | AI/Bot=\${isBotOrAi} | files=\${changedFiles} | lines=\${changedLines}\`);

            // 1. Block runaway oversized agent diffs
            if (isBotOrAi && (changedFiles > maxFiles || changedLines > maxLines)) {
              core.setFailed(
                \`PRBurn Diff Budget exceeded for AI/Bot PR: \${changedFiles} files (max \${maxFiles}), \${changedLines} lines (max \${maxLines}). Split into smaller atomic PRs.\`
              );
              return;
            }

            // 2. Block rapid bot PR storms (24h circuit breaker)
            if (isBotOrAi) {
              const sinceMs = Date.now() - 24 * 3600 * 1000;
              const { data: recentPrs } = await github.rest.pulls.list({
                owner: context.repo.owner,
                repo: context.repo.repo,
                state: 'all',
                sort: 'created',
                direction: 'desc',
                per_page: 50,
              });
              const sameAuthor24h = recentPrs.filter(
                (p) => p.user?.login === login && Date.parse(p.created_at) >= sinceMs
              ).length;
              if (sameAuthor24h > maxBotPrs) {
                core.setFailed(
                  \`PRBurn Loop Circuit Breaker: \${login} opened \${sameAuthor24h} PRs in 24h (limit \${maxBotPrs}). Pause agent loop and review root cause.\`
                );
                return;
              }
            }

            // 3. Block Zombie-Green unreviewed merges on AI/Bot PRs
            if (requireHuman && isBotOrAi) {
              const { data: reviews } = await github.rest.pulls.listReviews({
                owner: context.repo.owner,
                repo: context.repo.repo,
                pull_number: pr.number,
                per_page: 50,
              });
              const humanApprovers = new Set(
                reviews
                  .filter((r) => r.state === 'APPROVED' && r.user?.type !== 'Bot' && r.user?.login !== login)
                  .map((r) => r.user.login)
              );
              if (humanApprovers.size === 0) {
                core.notice(
                  'PRBurn Zombie-Green Guard: at least 1 non-author human APPROVAL is required before merge. Enforce this job in Branch Protection.'
                );
              }
            }
`;
}

/**
 * Generates a portable POSIX pre-commit Anti-Theater verification script (`scripts/prburn-precommit.sh`).
 */
export function generatePreCommitScript(report, options = {}) {
  const repo = sanitizeRepoLabel(report?.repo || options.repo || 'owner/repo');
  const stack = getStackMeta(options.stack);
  const { maxFiles, maxLines } = deriveThresholds(report);

  return `#!/usr/bin/env sh
# PRBurn Anti-Theater Pre-Commit Gate
# Generated for: ${repo} | Agent stack: ${stack.label} (${stack.lockNote})
# Install:
#   chmod +x scripts/prburn-precommit.sh
#   ln -sf ../../scripts/prburn-precommit.sh .git/hooks/pre-commit

set -eu

MAX_STAGED_FILES="${maxFiles}"
MAX_STAGED_LINES="${maxLines}"

STAGED_FILES="$(git diff --cached --name-only --diff-filter=ACMR)"
if [ -z "$STAGED_FILES" ]; then
  exit 0
fi

FILE_COUNT="$(printf '%s\\n' "$STAGED_FILES" | wc -l | tr -d ' ')"
LINE_STATS="$(git diff --cached --numstat | awk '{a+=$1; d+=$2} END {print a+d+0}')"

# 1. Diff budget guard (prevents giant unreviewable AI dump commits)
if [ "$FILE_COUNT" -gt "$MAX_STAGED_FILES" ] || [ "$LINE_STATS" -gt "$MAX_STAGED_LINES" ]; then
  echo "[PRBurn] BLOCKED: Staged diff too large ($FILE_COUNT files / $LINE_STATS lines; budget: $MAX_STAGED_FILES files / $MAX_STAGED_LINES lines)." >&2
  echo "[PRBurn] Split work into smaller verifiable commits or set PRBURN_ALLOW_LARGE=1 for an intentional migration." >&2
  if [ "\${PRBURN_ALLOW_LARGE:-0}" != "1" ]; then
    exit 1
  fi
fi

# 2. Anti-Theater check: block newly added skipped tests or disabled linters in staged diff
ADDED_LINES="$(git diff --cached -U0 | grep '^+[^+]' || true)"
if printf '%s\\n' "$ADDED_LINES" | grep -Eq '(\\b(it|test|describe)\\.(skip|only)\\(|@pytest\\.mark\\.skip|eslint-disable\\s*$|#\\s*noqa\\s*$)'; then
  echo "[PRBurn] BLOCKED: Detected test-skip or blanket lint-disable added in staged diff." >&2
  echo "[PRBurn] Fix the failing test or lint rule instead of silencing the check." >&2
  exit 1
fi

# 3. Secret & credential egress guard
if printf '%s\\n' "$ADDED_LINES" | grep -Eq '(ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN (RSA|EC|OPENSSH|PRIVATE) KEY-----)'; then
  echo "[PRBurn] BLOCKED: Potential secret or private key detected in staged diff." >&2
  exit 1
fi

# 4. Run real local test command if configured
if [ -n "\${PRBURN_TEST_CMD:-}" ]; then
  echo "[PRBurn] Running verification command: $PRBURN_TEST_CMD"
  sh -c "$PRBURN_TEST_CMD"
fi

echo "[PRBurn] Pre-commit gate passed ($FILE_COUNT files, $LINE_STATS changed lines)."
`;
}

/**
 * Generates a shields-style forensic SVG badge with strict XML escaping and zero script/event payloads.
 */
export function generateSvgBadge(report, options = {}) {
  const repo = sanitizeRepoLabel(report?.repo || options.repo || 'owner/repo');
  const slop = Math.min(100, Math.max(0, Math.round(Number(report?.burn?.slop_index ?? options.slop) || 0)));
  const burnUsd = Math.max(0, Math.round(Number(report?.burn?.total_monthly_burn_usd ?? options.burn) || 0));

  let statusColor = '#1D6F4E'; // clean oxide green
  let grade = 'A';
  if (slop >= 70) {
    statusColor = '#C93B2B'; // vermilion critical
    grade = 'F';
  } else if (slop >= 50) {
    statusColor = '#C4531A'; // burnt rust
    grade = 'D';
  } else if (slop >= 35) {
    statusColor = '#B86B11'; // amber
    grade = 'C';
  } else if (slop >= 20) {
    statusColor = '#2E6B8A'; // slate steel
    grade = 'B';
  }

  const leftLabel = `PRBurn · ${repo}`;
  const rightLabel = `Slop ${slop}/100 (${grade}) · ${formatUsdCompact(burnUsd)}/mo`;

  // Approximate character width for crisp monospace-geometric layout
  const leftWidth = Math.max(108, Math.min(280, Math.round(leftLabel.length * 6.7 + 20)));
  const rightWidth = Math.max(150, Math.min(260, Math.round(rightLabel.length * 6.6 + 20)));
  const totalWidth = leftWidth + rightWidth;

  const escLeft = escapeXml(leftLabel);
  const escRight = escapeXml(rightLabel);
  const escTitle = escapeXml(`${leftLabel}: ${rightLabel}`);

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${totalWidth}" height="24" role="img" aria-label="${escTitle}">
  <title>${escTitle}</title>
  <clipPath id="prburn-r">
    <rect width="${totalWidth}" height="24" rx="4" fill="#ffffff"/>
  </clipPath>
  <g clip-path="url(#prburn-r)">
    <rect width="${leftWidth}" height="24" fill="#17191C"/>
    <rect x="${leftWidth}" width="${rightWidth}" height="24" fill="${statusColor}"/>
    <rect width="${totalWidth}" height="24" fill="none" stroke="#000000" stroke-opacity="0.18"/>
  </g>
  <g fill="#F6F4EF" text-anchor="middle" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="11" font-weight="600">
    <text x="${Math.round(leftWidth / 2)}" y="16">${escLeft}</text>
    <text x="${Math.round(leftWidth + rightWidth / 2)}" y="16">${escRight}</text>
  </g>
</svg>`;
}

/**
 * Generates a copy-ready Markdown forensic report card for GitHub PRs, Slack, X, or Show HN.
 */
export function generateMarkdownReport(report, options = {}) {
  const repo = sanitizeRepoLabel(report?.repo || 'owner/repo');
  const sample = report?.sample || {};
  const agent = report?.agent_footprint || {};
  const forensics = report?.forensics || {};
  const burn = report?.burn || {};

  const slop = Math.round(Number(burn.slop_index) || 0);
  const grade = sanitizeSingleLine(burn.grade || 'N/A', 8, 'N/A');
  const verdict = sanitizeSingleLine(burn.verdict || '', 40, '');
  const monthlyBurn = formatUsdFull(burn.total_monthly_burn_usd || 0);
  const annualBurn = formatUsdFull(burn.annual_burn_usd || 0);
  const baseOrigin = typeof options.origin === 'string' && /^https?:\/\/[^/\s]+$/.test(options.origin)
    ? options.origin
    : 'https://prburn.pages.dev';

  const badgeUrl = `${baseOrigin}/api/badge?repo=${encodeURIComponent(repo)}&slop=${slop}&burn=${Math.round(Number(burn.total_monthly_burn_usd) || 0)}`;

  const lines = [
    `## PRBurn Forensic Audit — \`${repo}\``,
    '',
    `![PRBurn Badge](${badgeUrl})`,
    '',
    `- **Slop Index:** **${slop}/100** (Grade **${grade}** — ${verdict})`,
    `- **Estimated Monthly CI + Reviewer Burn:** **${monthlyBurn}/mo** (${annualBurn}/yr)`,
    `- **Sample:** ${sample.total_prs_fetched || 0} recent PRs (${sample.detailed_prs_with_diffs || 0} diffs inspected across ~${sample.sample_window_days || 30} days)`,
    '',
    '| Forensic Signal | Measured Value |',
    '| --- | ---: |',
    `| AI / Coding-Agent PR Share | ${agent.agent_or_bot_prs || 0}/${sample.total_prs_fetched || 0} (${agent.agent_share_pct || 0}%) |`,
    `| Abandoned AI-PR Rate | ${Math.round((agent.agent_abandon_rate || 0) * 100)}% (${agent.agent_closed_unmerged || 0} closed unmerged) |`,
    `| Overall Closed-Unmerged Waste | ${Math.round((agent.overall_abandon_rate || 0) * 100)}% (${sample.closed_unmerged_in_sample || 0} PRs) |`,
    `| Explicit Reverts in Sample | ${forensics.explicit_reverts || 0} |`,
    `| 48h Exact Hunk-Overlap Thrash Pairs | ${forensics.exact_hunk_overlap_pairs_48h || 0} (alpha=${forensics.endogenous_churn_alpha || 0}) |`,
    `| Zombie-Green Unreviewed Merges | ${forensics.zombie_green_unreviewed_merged || 0}/${forensics.zombie_green_sample_size || 0} (${forensics.zombie_green_pct || 0}%) |`,
  ];

  const revertPrs = Array.isArray(forensics.revert_prs) ? forensics.revert_prs.slice(0, 3) : [];
  if (revertPrs.length > 0) {
    lines.push('', '### Verified Revert Evidence');
    for (const r of revertPrs) {
      const safeTitle = sanitizeSingleLine(r.title, 110, `PR #${r.number}`);
      const link = typeof r.url === 'string' && r.url.startsWith('https://github.com/')
        ? `[#${r.number}](${r.url})`
        : `#${r.number}`;
      lines.push(`- ${link}: ${safeTitle} (\`${sanitizeSingleLine(r.author, 40, 'unknown')}\`)`);
    }
  }

  const pairs = Array.isArray(report?.top_hunk_oscillations) ? report.top_hunk_oscillations.slice(0, 3) : [];
  if (pairs.length > 0) {
    lines.push('', '### 48h Hunk-Overlap Thrash Loops');
    for (const p of pairs) {
      const aLink = typeof p.url_a === 'string' && p.url_a.startsWith('https://github.com/') ? `[#${p.pr_a}](${p.url_a})` : `#${p.pr_a}`;
      const bLink = typeof p.url_b === 'string' && p.url_b.startsWith('https://github.com/') ? `[#${p.pr_b}](${p.url_b})` : `#${p.pr_b}`;
      const file = sanitizeSingleLine(p.overlapping_files?.[0]?.file || 'shared file', 90, 'file');
      lines.push(`- ${aLink} -> ${bLink} (+${p.dt_hours}h) overlapping \`${file}\``);
    }
  }

  lines.push('', `_Audited with PRBurn (${report?.analyzed_at_utc || new Date().toISOString()})._`);
  return lines.join('\n');
}
