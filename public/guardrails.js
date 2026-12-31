/**
 * PRBurn — Guardrail & Killswitch Fix-Pack Generator
 * Pure ESM module (works in Node.js 20+ and modern browsers, zero dependencies).
 *
 * Generates:
 *   1. `.github/workflows/prburn-gate.yml` (CI loop & Zombie-Green breaker)
 *   2. `scripts/prburn-precommit.sh` (Anti-Theater local pre-commit gate)
 *   3. Shareable Forensic SVG Badge (strict XML escaping, zero XSS)
 *   4. Copyable Markdown Report Card (GitHub PR / Slack / X / Show HN)
 */

import {
  AGENT_BODY_CLAUSE_SPLIT_SOURCE,
  AGENT_BODY_NEGATION_SOURCE,
  AGENT_BODY_SOURCE,
  AGENT_BOT_LOGIN_SOURCE,
  AGENT_BRANCH_REF_SOURCE,
  DEFAULT_COST_ASSUMPTIONS,
  DEP_OR_MIRROR_BOT_SOURCE,
  MIN_EXTRAPOLATION_SAMPLE_SIZE,
  MIN_EXTRAPOLATION_WINDOW_DAYS,
} from './analyzer.js';

const CONTROL_CHARS_RE = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g;
const STRICT_GITHUB_PR_URL_RE = /^https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/pull\/\d+$/;
const STRICT_BADGE_REPO_RE = /^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/;
const CANONICAL_ORIGIN = 'https://prburn.pages.dev';
const BARE_DOMAIN_RE = /\b([A-Za-z0-9-]+)\.([A-Za-z]{2,24})\b/g;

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

export function sanitizeMarkdownInline(value, maxLen = 110, fallback = '') {
  const firstLine = String(value ?? '').split(/[\r\n]/)[0] || '';
  let cleaned = firstLine
    .replace(CONTROL_CHARS_RE, '')
    .replace(/@/g, ' at ')
    .replace(/[\[\]()<>`|\\*_]/g, '');

  // Fixed-point loop neutralizes nested smuggling like "hthttps:tps://evil.ru" or "whttps:ww.evil.ru"
  for (let pass = 0; pass < 8; pass++) {
    const next = cleaned
      .replace(/(?:https?|javascript|data|vbscript)\s*:/gi, '')
      .replace(/:\/\//g, ' ')
      .replace(/\bwww\./gi, 'www·')
      .replace(BARE_DOMAIN_RE, '$1·$2');
    if (next === cleaned) break;
    cleaned = next;
  }

  cleaned = cleaned.replace(/\s+/g, ' ').trim().slice(0, maxLen);
  return cleaned || fallback;
}

export function sanitizeCodeSpan(value, maxLen = 90, fallback = 'shared file') {
  const firstLine = String(value ?? '').split(/[\r\n]/)[0] || '';
  const cleaned = firstLine
    .replace(CONTROL_CHARS_RE, '')
    .replace(/[`\\<>|]/g, '')
    .trim()
    .slice(0, maxLen);
  return cleaned || fallback;
}

export function sanitizeRepoLabel(value) {
  const firstLine = String(value ?? '').split(/[\r\n]/)[0] || '';
  const raw = firstLine.replace(CONTROL_CHARS_RE, '').trim().slice(0, 201);
  const safe = raw.replace(/[^A-Za-z0-9_./-]/g, '');
  return safe || 'owner/repo';
}

/**
 * Validates a repo slug with exact parity to functions/_badge_core.js (owner/repo, no '..' or '.' segments)
 * so generated /api/badge URLs never 400 on non-canonical offline dataset names.
 */
export function sanitizeBadgeRepoSlug(value, fallback = 'local/offline-dataset') {
  const firstLine = String(value ?? '').split(/[\r\n]/)[0] || '';
  const trimmed = firstLine.replace(CONTROL_CHARS_RE, '').trim();
  if (!trimmed || trimmed.includes('..') || !STRICT_BADGE_REPO_RE.test(trimmed)) return fallback;
  const [owner, name] = trimmed.split('/');
  if (owner === '.' || owner === '..' || name === '.' || name === '..') return fallback;
  return trimmed;
}

export function sanitizeOrigin(origin) {
  if (typeof origin !== 'string' || !origin.trim()) return CANONICAL_ORIGIN;
  const trimmed = origin.trim().replace(/\/+$/, '');
  try {
    const u = new URL(trimmed);
    if (trimmed !== u.origin) return CANONICAL_ORIGIN;
    const host = u.hostname.toLowerCase();
    if (!/^[a-z0-9.-]+$/.test(host)) return CANONICAL_ORIGIN;
    if (u.protocol === 'https:' && (host === 'prburn.pages.dev' || host.endsWith('.prburn.pages.dev'))) {
      return u.origin;
    }
    if ((u.protocol === 'http:' || u.protocol === 'https:') && (host === 'localhost' || host === '127.0.0.1')) {
      return u.origin;
    }
    return CANONICAL_ORIGIN;
  } catch {
    return CANONICAL_ORIGIN;
  }
}

/**
 * Builds a canonical `?repo=owner/repo` deep-link URL using sanitizeOrigin()
 * and strict `owner/repo` validation. Falls back to `${base}/` for non-canonical slugs.
 */
export function buildDeepLinkUrl(repo, origin) {
  const base = sanitizeOrigin(origin);
  if (typeof repo !== 'string' || !repo || repo !== repo.trim()) return `${base}/`;
  if (repo.includes('..') || !STRICT_BADGE_REPO_RE.test(repo)) return `${base}/`;
  const [owner, name] = repo.split('/');
  if (!owner || !name || owner === '.' || owner === '..' || name === '.' || name === '..') {
    return `${base}/`;
  }
  return `${base}/?repo=${owner}/${name}`;
}

export function isStrictGitHubPrUrl(url) {
  return typeof url === 'string' && STRICT_GITHUB_PR_URL_RE.test(url);
}

export function truncateBadgeRepo(repo, maxChars = 36) {
  const s = sanitizeRepoLabel(repo);
  if (s.length <= maxChars) return s;
  return `${s.slice(0, maxChars - 1)}…`;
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
    ? report.thrashing_file_hotspots.slice(0, 5).map((h) => sanitizeSingleLine(h.file, 120, '')).filter(Boolean)
    : [];
  const hotspotComment = hotspots.length
    ? hotspots.map((f) => `#   - ${f}`).join('\n')
    : '#   - (none detected in current sample)';

  return `# PRBurn AI-PR Guardrail & CI Burn Circuit Breaker
# Generated for: ${repo} | Target stack: ${stack.label}
# Drop into: .github/workflows/prburn-gate.yml
# Require job "Enforce Diff Budget, Loop Cap & Human Review" in Branch Protection.
# Hotspots flagged in forensic scan:
${hotspotComment}

name: PRBurn Guardrail Gate

on:
  pull_request:
    types: [opened, synchronize, reopened, ready_for_review]
  pull_request_review:
    types: [submitted, dismissed]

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
      - name: Evaluate AI-PR diff budget, loop frequency & human review
        uses: actions/github-script@v7
        env:
          MAX_FILES: "${maxFiles}"
          MAX_LINES: "${maxLines}"
          MAX_BOT_PRS_24H: "${maxBotPrs24h}"
          REQUIRE_HUMAN_APPROVAL: "${requireHumanApproval ? 'true' : 'false'}"
          # "all" blocks Zombie-Green unreviewed merges across ALL PRs (including human-account AI PRs); set "ai_only" to gate only detected AI/bot PRs
          ENFORCE_HUMAN_REVIEW_SCOPE: "all"
          # "author" counts PRs by the same author in 24h; set "all_bots" to cap combined bot-alias bursts
          LOOP_SCOPE: "author"
          ZOMBIE_WARN_ONLY: "false"
        with:
          script: |
            let pr = context.payload.pull_request;
            if (!pr) return;

            // pull_request_review payloads may omit changed_files/additions/deletions
            if (typeof pr.changed_files !== 'number') {
              const { data: fullPr } = await github.rest.pulls.get({
                owner: context.repo.owner,
                repo: context.repo.repo,
                pull_number: pr.number,
              });
              pr = fullPr;
            }

            const maxFiles = Number(process.env.MAX_FILES);
            const maxLines = Number(process.env.MAX_LINES);
            const maxBotPrs = Number(process.env.MAX_BOT_PRS_24H);
            const requireHuman = process.env.REQUIRE_HUMAN_APPROVAL === 'true';
            const reviewScope = (process.env.ENFORCE_HUMAN_REVIEW_SCOPE || 'all').toLowerCase();
            const loopScope = (process.env.LOOP_SCOPE || 'author').toLowerCase();
            const warnOnly = process.env.ZOMBIE_WARN_ONLY === 'true';

            const depMirrorRe = new RegExp(${JSON.stringify(DEP_OR_MIRROR_BOT_SOURCE)}, 'i');
            const botLoginRe = new RegExp(${JSON.stringify(AGENT_BOT_LOGIN_SOURCE)}, 'i');
            const aiBranchRe = new RegExp(${JSON.stringify(AGENT_BRANCH_REF_SOURCE)}, 'i');
            const aiBodyGlobalRe = new RegExp(${JSON.stringify(AGENT_BODY_SOURCE)}, 'gi');
            const aiBodyClauseSplitRe = new RegExp(${JSON.stringify(AGENT_BODY_CLAUSE_SPLIT_SOURCE)}, 'i');
            const aiBodyNegationRe = new RegExp(${JSON.stringify(AGENT_BODY_NEGATION_SOURCE)}, 'i');
            const hasAiBodySignal = (body) => {
              const text = String(body || '').slice(0, 4000);
              if (!text) return false;
              aiBodyGlobalRe.lastIndex = 0;
              let m;
              while ((m = aiBodyGlobalRe.exec(text)) !== null) {
                const before = text.slice(0, m.index);
                const clauses = before.split(aiBodyClauseSplitRe);
                const clausePrefix = clauses[clauses.length - 1] || '';
                if (!aiBodyNegationRe.test(clausePrefix)) return true;
                if (m[0].length === 0) aiBodyGlobalRe.lastIndex += 1;
              }
              return false;
            };

            const repoOwnerLower = (context.repo.owner || '').toLowerCase();
            const repoNameLower = (context.repo.repo || '').toLowerCase();
            const isDepOrMirrorBot = (targetPr) => {
              const uLogin = targetPr.user?.login || '';
              if (!depMirrorRe.test(uLogin)) return false;
              return targetPr.user?.type === 'Bot' || /\\[bot\\]$/i.test(uLogin) || /^(snyk-bot|renovate-bot|copybara-github)$/i.test(uLogin);
            };
            const classifyPrBotOrAi = (targetPr) => {
              const uLogin = targetPr.user?.login || '';
              if (isDepOrMirrorBot(targetPr)) return false;
              const uBody = (targetPr.body || '').slice(0, 4000);
              const uBranch = targetPr.head?.ref || '';
              if (targetPr.user?.type === 'Bot' || botLoginRe.test(uLogin) || hasAiBodySignal(uBody)) return true;
              const bm = uBranch.match(aiBranchRe);
              if (bm) {
                const tok = bm[2].toLowerCase();
                if (!repoNameLower.includes(tok) && !repoOwnerLower.includes(tok)) return true;
              }
              return false;
            };

            const login = pr.user?.login || '';
            const depMirrorBot = isDepOrMirrorBot(pr);
            const isBotOrAi = classifyPrBotOrAi(pr);

            const changedFiles = Number(pr.changed_files || 0);
            const changedLines = Number(pr.additions || 0) + Number(pr.deletions || 0);
            core.info(\`PR #\${pr.number} by \${login} | AI/Bot=\${isBotOrAi} | DepMirror=\${depMirrorBot} | files=\${changedFiles} | lines=\${changedLines}\`);

            // Exclude dependency/mirror bots (Dependabot, Renovate, Copybara, Mergify, etc.) from AI diff budget & loop cap
            if (depMirrorBot) {
              core.info(\`Skipping AI diff/loop gates for dependency/mirror bot \${login}.\`);
            }

            // 1. Block runaway oversized agent diffs
            if (isBotOrAi && (changedFiles > maxFiles || changedLines > maxLines)) {
              core.setFailed(
                \`PRBurn Diff Budget exceeded for AI/Bot PR: \${changedFiles} files (max \${maxFiles}), \${changedLines} lines (max \${maxLines}). Split into smaller atomic PRs.\`
              );
              return;
            }

            // 2. Block rapid bot PR storms (paginated 24h circuit breaker, safety cap 500 recent PRs with truncation warning)
            if (isBotOrAi) {
              const sinceMs = Date.now() - 24 * 3600 * 1000;
              const MAX_INSPECT = 500;
              let burstCount24h = 0;
              let inspected = 0;
              let reachedOlder = false;
              for await (const { data: page } of github.paginate.iterator(github.rest.pulls.list, {
                owner: context.repo.owner,
                repo: context.repo.repo,
                state: 'all',
                sort: 'created',
                direction: 'desc',
                per_page: 100,
              })) {
                for (const p of page) {
                  inspected += 1;
                  if (Date.parse(p.created_at) < sinceMs) {
                    reachedOlder = true;
                    break;
                  }
                  const match =
                    loopScope === 'all_bots'
                      ? classifyPrBotOrAi(p)
                      : Boolean(login) && (p.user?.login || '').toLowerCase() === login.toLowerCase();
                  if (match) burstCount24h += 1;
                  if (inspected >= MAX_INSPECT) break;
                }
                if (reachedOlder || inspected >= MAX_INSPECT) break;
              }
              if (inspected >= MAX_INSPECT && !reachedOlder) {
                core.warning(\`PRBurn 24h loop check reached safety cap (\${MAX_INSPECT} PRs) before covering the full 24h window.\`);
              }
              if (burstCount24h > maxBotPrs) {
                core.setFailed(
                  \`PRBurn Loop Circuit Breaker (\${loopScope}): \${burstCount24h} PRs opened in 24h (limit \${maxBotPrs}). Pause agent loop and review root cause.\`
                );
                return;
              }
            }

            // 3. Fail-closed Zombie-Green guard: latest decisive review state per non-author human reviewer
            const enforceReviewOnThisPr = !depMirrorBot && (reviewScope === 'all' ? true : isBotOrAi);
            if (requireHuman && enforceReviewOnThisPr) {
              const reviews = await github.paginate(github.rest.pulls.listReviews, {
                owner: context.repo.owner,
                repo: context.repo.repo,
                pull_number: pr.number,
                per_page: 100,
              });
              const orderedReviews = reviews
                .filter((r) => r && typeof r === 'object')
                .map((r, idx) => ({
                  review: r,
                  idx,
                  ts: Date.parse(r.submitted_at || r.created_at || '') || 0,
                }))
                .sort((a, b) => (a.ts !== b.ts ? a.ts - b.ts : a.idx - b.idx));
              const latestDecision = new Map();
              const authorLower = login.toLowerCase();
              for (const { review: r } of orderedReviews) {
                const reviewer = r.user?.login || '';
                if (!reviewer || r.user?.type === 'Bot' || botLoginRe.test(reviewer) || depMirrorRe.test(reviewer) || reviewer.toLowerCase() === authorLower) continue;
                const st = String(r.state || '').toUpperCase();
                if (st === 'APPROVED' || st === 'CHANGES_REQUESTED' || st === 'DISMISSED') {
                  latestDecision.set(reviewer.toLowerCase(), st);
                }
              }
              const activeApprovers = [...latestDecision.values()].filter((st) => st === 'APPROVED').length;
              if (activeApprovers === 0) {
                const msg =
                  'PRBurn Zombie-Green Guard: at least 1 active non-author human APPROVAL is required before merge (superseded or dismissed approvals do not count).';
                if (warnOnly) core.notice(msg);
                else core.setFailed(msg);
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
# PRBurn Anti-Theater Pre-Commit Gate (POSIX sh + POSIX ERE for Linux, macOS BSD & BusyBox)
# Advisory local ergonomics ONLY (client-side hooks can be skipped with --no-verify);
# always pair with server-side branch-protected .github/workflows/prburn-gate.yml!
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

FILE_COUNT="$(printf '%s\\n' "$STAGED_FILES" | wc -l | tr -d '[:space:]')"
LINE_STATS="$(git diff --cached --numstat | awk '{if ($1 != "-" && $2 != "-") {a+=$1; d+=$2}} END {print a+d+0}')"

# 1. Diff budget guard (prevents giant unreviewable AI dump commits)
if [ "$FILE_COUNT" -gt "$MAX_STAGED_FILES" ] || [ "$LINE_STATS" -gt "$MAX_STAGED_LINES" ]; then
  if [ "\${PRBURN_ALLOW_LARGE:-0}" = "1" ]; then
    echo "[PRBurn] WARNING: PRBURN_ALLOW_LARGE=1 override active ($FILE_COUNT files / $LINE_STATS lines > budget $MAX_STAGED_FILES/$MAX_STAGED_LINES); server-side CI gate still applies." >&2
  else
    echo "[PRBurn] BLOCKED: Staged diff too large ($FILE_COUNT files / $LINE_STATS lines; budget: $MAX_STAGED_FILES files / $MAX_STAGED_LINES lines)." >&2
    echo "[PRBurn] Split work into smaller verifiable commits or set PRBURN_ALLOW_LARGE=1 for an intentional migration." >&2
    exit 1
  fi
fi

# 2. Anti-Theater check (strict POSIX awk + ERE): track unified diff header state so file headers ('+++ b/...')
# are skipped while added hunk lines beginning with '+' or '++ ' are preserved verbatim.
ADDED_LINES="$(git diff --cached -U0 | awk 'BEGIN{hdr=1} /^diff --git /{hdr=1; next} /^@@ /{hdr=0; next} hdr{next} /^\\+/{print substr($0,2)}' | tr -d '\\r' || true)"
if printf '%s\\n' "$ADDED_LINES" | grep -Eq '((^|[^[:alnum:]_])(it|test|describe)\\.(skip|only)\\(|@pytest\\.mark\\.skip|eslint-disable(-next-line|-line)?([[:space:]]|$|[^[:alnum:]_-])|#[[:space:]]*noqa(:|[[:space:]]*$))'; then
  echo "[PRBurn] BLOCKED: Detected test-skip or lint-disable added in staged diff." >&2
  echo "[PRBurn] Fix the failing test or lint rule instead of silencing the check." >&2
  exit 1
fi

# 3. Secret & credential egress guard (strict POSIX ERE; matches hyphenated sk-proj- / sk-ant- keys and RSA/EC/OPENSSH/PKCS#8 private keys)
if printf '%s\\n' "$ADDED_LINES" | grep -Eq '(ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN ((RSA|EC|OPENSSH) )?PRIVATE KEY-----)'; then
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

function parseSlopIndex(raw) {
  if (raw === null || raw === undefined || typeof raw === 'boolean') return null;
  if (typeof raw === 'string' && raw.trim() === '') return null;
  const n = Number(raw);
  if (!Number.isFinite(n)) return null;
  return Math.min(100, Math.max(0, Math.round(n)));
}

function safeAssumptionNum(val, fallback) {
  if (val === null || val === undefined || typeof val === 'boolean') return fallback;
  if (typeof val === 'string' && val.trim() === '') return fallback;
  const n = Number(val);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

/**
 * Generates a shields-style forensic SVG badge with strict XML escaping and zero script/event payloads.
 */
export function generateSvgBadge(report, options = {}) {
  const repo = sanitizeRepoLabel(report?.repo || options.repo || 'owner/repo');
  const displayRepo = truncateBadgeRepo(repo, 22);
  const rawSlop = report?.burn?.slop_index ?? options.slop;
  const slop = parseSlopIndex(rawSlop);
  const burnUsd = Math.max(0, Math.round(Number(report?.burn?.total_monthly_burn_usd ?? options.burn) || 0));

  let statusColor = '#4C525C';
  let grade = 'N/A';
  if (slop !== null) {
    statusColor = '#1D6F4E';
    grade = 'A';
    if (slop >= 70) {
      statusColor = '#C93B2B';
      grade = 'F';
    } else if (slop >= 50) {
      statusColor = '#C4531A';
      grade = 'D';
    } else if (slop >= 35) {
      statusColor = '#B86B11';
      grade = 'C';
    } else if (slop >= 20) {
      statusColor = '#2E6B8A';
      grade = 'B';
    }
  }

  const leftLabel = `PRBurn (self-reported) · ${displayRepo}`;
  const fullLeftLabel = `PRBurn (self-reported) · ${repo}`;
  const rightLabel =
    slop !== null
      ? `Slop ${slop}/100 (${grade}) · ${formatUsdCompact(burnUsd)}/mo est.`
      : 'Slop N/A · Unscored';

  const leftWidth = Math.max(112, Math.round(leftLabel.length * 6.8 + 22));
  const rightWidth = Math.max(154, Math.round(rightLabel.length * 6.8 + 22));
  const totalWidth = leftWidth + rightWidth;

  const escLeft = escapeXml(leftLabel);
  const escRight = escapeXml(rightLabel);
  const escTitle = escapeXml(`${fullLeftLabel}: ${rightLabel}`);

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
 * Generates a copy-ready Markdown forensic report card with strict URL, origin, and Markdown sanitization.
 */
export function generateMarkdownReport(report, options = {}) {
  const repo = sanitizeRepoLabel(report?.repo || 'owner/repo');
  const sample = report?.sample || {};
  const agent = report?.agent_footprint || {};
  const forensics = report?.forensics || {};
  const burn = report?.burn || {};

  const slopNum = parseSlopIndex(burn.slop_index);
  const hasSlop = slopNum !== null;
  const slopDisplay = hasSlop ? `**${slopNum}/100**` : '**N/A**';
  const grade = hasSlop ? sanitizeMarkdownInline(burn.grade || 'N/A', 12, 'N/A') : 'N/A';
  const verdict = sanitizeMarkdownInline(burn.verdict || '', 60, '');

  const observedBurn = formatUsdFull(burn.observed_sample_burn_usd || 0);
  const monthlyBurn = formatUsdFull(burn.total_monthly_burn_usd || 0);
  const annualBurn = formatUsdFull(burn.annual_burn_usd || 0);
  const rawDays = Number.isFinite(Number(sample.raw_window_days ?? sample.sample_window_days))
    ? Number(sample.raw_window_days ?? sample.sample_window_days)
    : 30;
  const scaleFactor = Number.isFinite(Number(burn.monthly_scale_factor)) ? Number(burn.monthly_scale_factor) : 1;
  const windowCapped = Boolean(burn.window_capped) || (rawDays > 0 && rawDays < MIN_EXTRAPOLATION_WINDOW_DAYS);
  const windowNote = windowCapped
    ? `capped ${scaleFactor.toFixed(1)}× from ${rawDays}d window (<${MIN_EXTRAPOLATION_WINDOW_DAYS}d floor; directional estimate)`
    : `${scaleFactor.toFixed(2)}× from ${rawDays}d window`;
  const a = burn.assumptions && typeof burn.assumptions === 'object'
    ? { ...DEFAULT_COST_ASSUMPTIONS, ...burn.assumptions }
    : DEFAULT_COST_ASSUMPTIONS;
  const ciCostStr = safeAssumptionNum(a.ciCostPerMinUsd, DEFAULT_COST_ASSUMPTIONS.ciCostPerMinUsd).toFixed(3);
  const ciMinStr = String(Math.round(safeAssumptionNum(a.ciMinutesPerRun, DEFAULT_COST_ASSUMPTIONS.ciMinutesPerRun)));
  const ciRunsStr = String(safeAssumptionNum(a.ciRunsPerPr, DEFAULT_COST_ASSUMPTIONS.ciRunsPerPr));
  const revHrStr = String(Math.round(safeAssumptionNum(a.reviewerHourlyUsd, DEFAULT_COST_ASSUMPTIONS.reviewerHourlyUsd)));
  const revMinStr = String(Math.round(safeAssumptionNum(a.reviewerMinutesPerPr, DEFAULT_COST_ASSUMPTIONS.reviewerMinutesPerPr)));
  const revMultStr = String(safeAssumptionNum(a.revertMultiplier, DEFAULT_COST_ASSUMPTIONS.revertMultiplier));

  const baseOrigin = sanitizeOrigin(options.origin);
  const badgeRepo = sanitizeBadgeRepoSlug(report?.repo);
  const badgeSlopParam = hasSlop ? String(slopNum) : 'na';
  const badgeBurnParam = hasSlop ? Math.max(0, Math.round(Number(burn.total_monthly_burn_usd) || 0)) : 0;
  const badgeUrl = `${baseOrigin}/api/badge?repo=${encodeURIComponent(badgeRepo)}&slop=${badgeSlopParam}&burn=${badgeBurnParam}`;
  const deepLinkUrl = report?.source_mode !== 'offline_json' ? buildDeepLinkUrl(report?.repo, baseOrigin) : `${baseOrigin}/`;
  const hasDeepLink = deepLinkUrl.includes('?repo=');

  const totalFetched = Math.max(0, Math.round(Number(sample.total_prs_fetched) || 0));
  const nonMirrorPrs = Math.max(0, Math.round(Number(sample.non_mirror_prs ?? totalFetched) || 0));
  const excludedMirrors = Math.max(0, Math.round(Number(sample.excluded_dep_mirror_prs ?? agent.dep_or_mirror_bot_prs) || 0));
  const detailedDiffs = Math.max(0, Math.round(Number(sample.detailed_prs_with_diffs) || 0));
  const agentPrs = Math.max(0, Math.round(Number(agent.agent_or_bot_prs) || 0));
  const agentShare = Number.isFinite(Number(agent.agent_share_pct)) ? Number(agent.agent_share_pct) : 0;
  const agentAbandonPct = Math.round(Math.max(0, Math.min(1, Number(agent.agent_abandon_rate) || 0)) * 100);
  const agentAbandonedCount = Math.max(0, Math.round(Number(agent.agent_closed_unmerged) || 0));
  const overallAbandonPct = Math.round(Math.max(0, Math.min(1, Number(agent.overall_abandon_rate) || 0)) * 100);
  const closedUnmerged = Math.max(0, Math.round(Number(sample.closed_unmerged_in_sample) || 0));
  const explicitReverts = Math.max(0, Math.round(Number(forensics.explicit_reverts) || 0));
  const hunkPairs = Math.max(0, Math.round(Number(forensics.exact_hunk_overlap_pairs_48h) || 0));
  const alpha = Number.isFinite(Number(forensics.endogenous_churn_alpha)) ? Number(forensics.endogenous_churn_alpha) : 0;

  const zombieSample = Math.max(0, Math.round(Number(forensics.zombie_green_sample_size) || 0));
  const zombieCount = Math.max(0, Math.round(Number(forensics.zombie_green_unreviewed_merged) || 0));
  const zombieLowTag = zombieSample > 0 && zombieSample < 10 ? ' · low-n damped' : '';
  const zombieCell =
    zombieSample > 0 && forensics.zombie_green_pct !== null && forensics.zombie_green_pct !== undefined
      ? `${zombieCount}/${zombieSample} (${Number(forensics.zombie_green_pct)}%${zombieLowTag})`
      : 'N/A (0 merged diffs)';

  const mirrorNote = excludedMirrors > 0 ? `; ${excludedMirrors} dep/mirror bots excluded` : '';
  const smallSample = Boolean(burn.small_sample) || (nonMirrorPrs > 0 && nonMirrorPrs < MIN_EXTRAPOLATION_SAMPLE_SIZE);
  const extrapolationWarning =
    typeof burn.extrapolation_warning === 'string' && burn.extrapolation_warning
      ? sanitizeMarkdownInline(burn.extrapolation_warning, 240, '')
      : smallSample || windowCapped
        ? `Low-confidence estimate: sample has n=${nonMirrorPrs} non-mirror PRs over ${rawDays}d (<${MIN_EXTRAPOLATION_SAMPLE_SIZE} PRs or <${MIN_EXTRAPOLATION_WINDOW_DAYS}d floor). Monthly/annual extrapolation is directional only — rely on observed sample waste (${observedBurn}).`
        : '';

  const sc = report?.scan_completeness && typeof report.scan_completeness === 'object' ? report.scan_completeness : null;
  const partialLine =
    sc && (sc.partial || sc.incomplete)
      ? `> **Partial / Incomplete Scan:** Detailed diffs/reviews fetched for ${Math.max(0, Math.round(Number(sc.fetched_detail_prs) || 0))}/${Math.max(0, Math.round(Number(sc.requested_detail_prs) || 0))} PRs (${Math.max(0, Math.round(Number(sc.failed_detail_prs) || 0))} failed, ${Math.max(0, Math.round(Number(sc.skipped_detail_prs) || 0))} skipped${Number(sc.truncated_pagination_prs) > 0 ? `, ${Math.round(Number(sc.truncated_pagination_prs))} pagination-truncated` : ''}).`
      : '';

  const lines = [
    `## PRBurn Forensic Audit — \`${repo}\` (self-reported)`,
    '',
    `![PRBurn ${repo} (self-reported)](${badgeUrl})`,
    '',
    '> **Self-reported client-side estimate** — computed locally from pull request metadata; not server-attested.',
    ...(partialLine ? ['', partialLine] : []),
    '',
    `- **Slop Index:** ${slopDisplay} (Grade **${grade}**${verdict ? ` — ${verdict}` : ''})`,
    `- **Observed Sample Waste (unscaled estimate):** **${observedBurn}** across n=${nonMirrorPrs} non-mirror PRs (${rawDays}d created-at window)`,
    `- **Bounded Monthly CI + Reviewer Burn (estimate):** **${monthlyBurn}/mo** (${annualBurn}/yr · ${windowNote})`,
    `- **Estimate Assumptions:** CI $${ciCostStr}/min × ${ciMinStr} min × ${ciRunsStr} runs/PR · Reviewer $${revHrStr}/hr (${revMinStr} min/PR) · Rework multiplier ${revMultStr}× · Sample n=${nonMirrorPrs} PRs`,
    ...(extrapolationWarning ? [`- **Extrapolation Warning:** ${extrapolationWarning}`] : []),
    `- **Sample:** ${totalFetched} closed PRs fetched (n=${nonMirrorPrs} analyzed${mirrorNote}, ${detailedDiffs} diffs inspected)`,
    ...(hasDeepLink ? [`- **Interactive X-Ray:** [PRBurn Live X-Ray](${deepLinkUrl})`] : []),
    '',
    '| Forensic Signal | Measured Value |',
    '| --- | ---: |',
    `| AI / Coding-Agent PR Share | ${agentPrs}/${nonMirrorPrs} (${agentShare}%) |`,
    `| Abandoned AI-PR Rate | ${agentAbandonPct}% (${agentAbandonedCount} closed unmerged) |`,
    `| Overall Closed-Unmerged Waste | ${overallAbandonPct}% (${closedUnmerged} PRs) |`,
    `| Explicit Reverts in Sample | ${explicitReverts} |`,
    `| 48h Merged Hunk-Overlap Thrash Pairs | ${hunkPairs} (alpha=${alpha}) |`,
    `| Zombie-Green Unreviewed Merges | ${zombieCell} |`,
  ];

  const revertPrs = Array.isArray(forensics.revert_prs) ? forensics.revert_prs.slice(0, 3) : [];
  if (revertPrs.length > 0) {
    lines.push('', '### Verified Revert Evidence');
    for (const r of revertPrs) {
      const prNum = Math.max(0, Math.round(Number(r?.number) || 0));
      const safeTitle = sanitizeMarkdownInline(r?.title, 110, `PR #${prNum}`);
      const safeAuthor = sanitizeMarkdownInline(r?.author, 40, 'unknown');
      const link = isStrictGitHubPrUrl(r?.url) ? `[#${prNum}](${r.url})` : `#${prNum}`;
      lines.push(`- ${link}: ${safeTitle} (\`${safeAuthor}\`)`);
    }
  }

  const pairs = Array.isArray(report?.top_hunk_oscillations) ? report.top_hunk_oscillations.slice(0, 3) : [];
  if (pairs.length > 0) {
    lines.push('', '### 48h Merged Hunk-Overlap Thrash Loops');
    for (const p of pairs) {
      const prA = Math.max(0, Math.round(Number(p?.pr_a) || 0));
      const prB = Math.max(0, Math.round(Number(p?.pr_b) || 0));
      const dtH = Number.isFinite(Number(p?.dt_hours)) ? Number(p.dt_hours) : 0;
      const aLink = isStrictGitHubPrUrl(p?.url_a) ? `[#${prA}](${p.url_a})` : `#${prA}`;
      const bLink = isStrictGitHubPrUrl(p?.url_b) ? `[#${prB}](${p.url_b})` : `#${prB}`;
      const file = sanitizeCodeSpan(p?.overlapping_files?.[0]?.file, 90, 'shared file');
      lines.push(`- ${aLink} -> ${bLink} (+${dtH}h) overlapping \`${file}\``);
    }
  }

  const safeStamp = sanitizeMarkdownInline(report?.analyzed_at_utc || new Date().toISOString(), 40, new Date().toISOString());
  lines.push('', `_Self-reported client-side audit generated with PRBurn (${safeStamp})._`);
  return lines.join('\n');
}
