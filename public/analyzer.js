/**
 * PRBurn — Zero-Dependency ESM PR Forensics & CI Burn Engine
 * Works identically in Node.js 20+ and modern browsers (no Node builtins).
 *
 * Measures:
 *   - Coding-agent & AI-attributed PR footprint (excluding dependency/mirror bots)
 *   - Rejected / abandoned AI-PR waste rate
 *   - Explicit revert density
 *   - 48-hour exact hunk-overlap thrashing loops (±5 lines on non-noise files)
 *   - "Zombie-Green" unreviewed merges (0 non-author human approvals)
 *   - Transparent monthly CI + reviewer burn dollar projections
 */

export const ANALYZER_VERSION = '1.1.1';

export const REPO_SLUG_RE = /^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/;
export const MIN_EXTRAPOLATION_WINDOW_DAYS = 7;
export const MIN_EXTRAPOLATION_SAMPLE_SIZE = 10;
export const MIN_ZOMBIE_FULL_CONFIDENCE_SAMPLE = 10;
export const MAX_WINDOW_DAYS = 3650;
export const MAX_OFFLINE_PRS = 2000;
export const MAX_FILES_PER_PR = 300;
export const MAX_HUNK_PAIRWISE_CHECKS = 25000;
export const MAX_HUNK_OPS = 500000;

export const DEP_OR_MIRROR_BOT_SOURCE =
  '^(dependabot(-preview)?\\[bot\\]|renovate\\[bot\\]|renovate-bot|copyberry\\[bot\\]|copybara(-service)?\\[bot\\]|copybara-github|mergify\\[bot\\]|kodiak\\[bot\\]|bors\\[bot\\]|release-please\\[bot\\]|changesets(-bot)?\\[bot\\]|greenkeeper\\[bot\\]|snyk-bot|pre-commit-ci\\[bot\\]|imgbot\\[bot\\]|allcontributors\\[bot\\])$';
export const AGENT_BOT_LOGIN_SOURCE =
  '^(.+\\[bot\\]|copilot|copilot-swe-agent|github-copilot|copilot-bot|devin|devin-ai-integration|devin-bot|claude|claude-bot|claude-code|claude-agent|codex|codex-bot|openai-codex|cursor|cursor-agent|cursor-bot|cursoragent|coderabbitai|coderabbit-bot|sweep-ai|sweep-bot|openhands|openhands-agent|openhands-bot|allhands-bot|all-hands-bot|github-actions|aider-bot|factory-droid|junie-bot|qodo-merge-pro|qodo-bot|cody-agent|opencode-agent|opencode-bot|gemini-code-assist|gemini-bot|cline-bot|roo-bot|windsurf-bot|swe-agent|roboclaw-bot|bors-bot)$';
export const AGENT_BRANCH_REF_SOURCE =
  '(^|\\/|-|_)(copilot|devin|claude|codex|cursor|opencode|openhands|autofix|swe-agent|aider|cline|roo|windsurf|gemini|agent-fix)(\\/|-|_|$)';
export const AGENT_BODY_SOURCE =
  '(co-authored-by:.*(claude|copilot|codex|gemini|cursor|devin|opencode|openhands|anthropic|openai|aider|cline|windsurf|roo)|generated\\s+(with|by)\\s+(claude|codex|copilot|cursor|devin|opencode|openhands|gemini|ai|aider|cline|roo|windsurf)|🤖\\s*generated\\s+with|claude\\s+code\\s+session|made\\s+with\\s+cursor)';
export const AGENT_BODY_CLAUSE_SPLIT_SOURCE =
  '(?:[\\r\\n.!?;:,\\u2014\\u2013()]+|\\s+-\\s+|\\b(?:but|however|although|though|yet|whereas|while)\\b)';
export const AGENT_BODY_NEGATION_SOURCE =
  "\\b(?:not|no(?!-)|never|without|neither|nor|cannot|(?:isn|wasn|aren|weren|don|doesn|didn|won|wouldn|can|couldn|shouldn|hasn|haven|hadn)['\\u2019]t)\\b";

const DEP_OR_MIRROR_BOT_RE = new RegExp(DEP_OR_MIRROR_BOT_SOURCE, 'i');
const BOT_LOGIN_RE = new RegExp(AGENT_BOT_LOGIN_SOURCE, 'i');
const AI_REF_RE = new RegExp(AGENT_BRANCH_REF_SOURCE, 'i');
const AI_BODY_GLOBAL_RE = new RegExp(AGENT_BODY_SOURCE, 'gi');
const AI_BODY_CLAUSE_SPLIT_RE = new RegExp(AGENT_BODY_CLAUSE_SPLIT_SOURCE, 'i');
const AI_BODY_NEGATION_RE = new RegExp(AGENT_BODY_NEGATION_SOURCE, 'i');
const FIX_TITLE_RE = /\b(fix|hotfix|revert|rollback|ci|lint|flaky|retry|format|typecheck|build|broken|oops|followup|follow-up|patch|regression)\b/i;
const REVERT_RE = /(^revert\b|\brevert(?:s|ed|ing)?\s+["'#\(]|\brevert\s+pr\b|\brollback\b|\bback\s*out\b)/i;
const NOISE_FILE_RE = /(package-lock\.json$|yarn\.lock$|pnpm-lock\.yaml$|bun\.lockb?$|Cargo\.lock$|poetry\.lock$|uv\.lock$|go\.sum$|composer\.lock$|Gemfile\.lock$|\/i18n\/|\/locales?\/|translation\.json$|\.snap$)/i;
const CONTROL_CHARS_RE = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g;

export const DEFAULT_COST_ASSUMPTIONS = Object.freeze({
  ciMinutesPerRun: 14,
  ciRunsPerPr: 2.4,
  ciCostPerMinUsd: 0.016,
  reviewerHourlyUsd: 115,
  reviewerMinutesPerPr: 18,
  agentAbandonedReviewWeight: 0.5,
  humanAbandonedReviewWeight: 0.25,
  revertMultiplier: 2.2,
  windowDaysFallback: 30,
});

function clampNum(val, min, max, fallback) {
  const n = Number(val);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, n));
}

function round2(n) {
  return Math.round((Number(n) || 0) * 100) / 100;
}

function round1(n) {
  return Math.round((Number(n) || 0) * 10) / 10;
}

function round3(n) {
  return Math.round((Number(n) || 0) * 1000) / 1000;
}

function sanitizeText(val, maxLen = 220, fallback = '') {
  const s = String(val ?? '')
    .replace(CONTROL_CHARS_RE, '')
    .replace(/[\r\n]+/g, ' ')
    .trim()
    .slice(0, maxLen);
  return s || fallback;
}

export function normalizeAssumptions(input = {}) {
  const src = input && typeof input === 'object' ? input : {};
  return {
    ciMinutesPerRun: clampNum(src.ciMinutesPerRun, 1, 240, DEFAULT_COST_ASSUMPTIONS.ciMinutesPerRun),
    ciRunsPerPr: clampNum(src.ciRunsPerPr, 0.5, 25, DEFAULT_COST_ASSUMPTIONS.ciRunsPerPr),
    ciCostPerMinUsd: clampNum(src.ciCostPerMinUsd, 0.001, 2.0, DEFAULT_COST_ASSUMPTIONS.ciCostPerMinUsd),
    reviewerHourlyUsd: clampNum(src.reviewerHourlyUsd, 10, 500, DEFAULT_COST_ASSUMPTIONS.reviewerHourlyUsd),
    reviewerMinutesPerPr: clampNum(src.reviewerMinutesPerPr, 1, 180, DEFAULT_COST_ASSUMPTIONS.reviewerMinutesPerPr),
    agentAbandonedReviewWeight: clampNum(
      src.agentAbandonedReviewWeight,
      0,
      1,
      DEFAULT_COST_ASSUMPTIONS.agentAbandonedReviewWeight
    ),
    humanAbandonedReviewWeight: clampNum(
      src.humanAbandonedReviewWeight,
      0,
      1,
      DEFAULT_COST_ASSUMPTIONS.humanAbandonedReviewWeight
    ),
    revertMultiplier: clampNum(src.revertMultiplier, 1, 10, DEFAULT_COST_ASSUMPTIONS.revertMultiplier),
    windowDaysFallback: clampNum(src.windowDaysFallback, 7, 365, DEFAULT_COST_ASSUMPTIONS.windowDaysFallback),
  };
}

/**
 * Validates and normalizes a GitHub repository identifier (`owner/repo` or `https://github.com/owner/repo`).
 */
export function validateRepoSlug(input) {
  if (typeof input !== 'string') {
    return { valid: false, slug: '', owner: '', repo: '', error: 'Repository must be a string in owner/repo format.' };
  }
  let cleaned = input.trim();
  if (!cleaned) {
    return { valid: false, slug: '', owner: '', repo: '', error: 'Enter a GitHub repository in owner/repo format.' };
  }

  // Strip full GitHub URL if user pasted one
  const urlMatch = cleaned.match(/^https?:\/\/github\.com\/([^/?#]+)\/([^/?#]+?)(?:\.git)?(?:\/.*)?$/i);
  if (urlMatch) {
    cleaned = `${urlMatch[1]}/${urlMatch[2]}`;
  } else {
    cleaned = cleaned.replace(/\.git$/i, '').replace(/^\/+|\/+$/g, '');
  }

  if (!REPO_SLUG_RE.test(cleaned)) {
    return {
      valid: false,
      slug: '',
      owner: '',
      repo: '',
      error: 'Invalid repository format. Use owner/repo (letters, numbers, dot, underscore, hyphen).',
    };
  }

  const [owner, repo] = cleaned.split('/');
  if (owner === '.' || owner === '..' || repo === '.' || repo === '..' || cleaned.includes('..')) {
    return { valid: false, slug: '', owner: '', repo: '', error: 'Repository name cannot contain path traversal segments.' };
  }

  return { valid: true, slug: `${owner}/${repo}`, owner, repo, error: null };
}

/**
 * Strictly parses and validates a `?repo=owner/repo` query string for safe deep-linking.
 * Accepts only a single canonical `owner/repo` parameter matching `REPO_SLUG_RE` (no URLs,
 * no whitespace padding, no `.`/`..` path traversal, no XSS characters, max 2048 chars).
 */
export function parseDeepLinkRepo(searchString) {
  if (typeof searchString !== 'string' || !searchString || searchString.length > 2048) return null;
  let raw;
  try {
    const params = new URLSearchParams(searchString);
    const all = params.getAll('repo');
    if (all.length !== 1) return null;
    raw = all[0];
  } catch {
    return null;
  }
  if (typeof raw !== 'string' || !raw || raw !== raw.trim()) return null;
  if (!REPO_SLUG_RE.test(raw) || raw.includes('..')) return null;
  const [owner, repo] = raw.split('/');
  if (!owner || !repo || owner === '.' || owner === '..' || repo === '.' || repo === '..') {
    return null;
  }
  return `${owner}/${repo}`;
}

/**
 * Parses unified diff hunk headers (`@@ -old,len +new,len @@`) into [start, end] line ranges.
 */
export function parseHunkRanges(patch) {
  if (!patch || typeof patch !== 'string') return [];
  const ranges = [];
  const re = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/gm;
  let m;
  while ((m = re.exec(patch)) !== null) {
    const start = Number(m[3]);
    const len = m[4] === undefined ? 1 : Number(m[4]);
    if (Number.isFinite(start) && Number.isFinite(len) && start >= 0) {
      ranges.push([start, start + Math.max(1, len)]);
    }
  }
  return ranges;
}

/**
 * Checks whether any hunk range in rA overlaps or sits within `pad` lines of any hunk range in rB.
 * Uses sort + O(|A|+|B|) two-pointer sweep to prevent O(|A|*|B|) quadratic DoS on crafted payloads.
 */
export function hunksOverlap(rA, rB, pad = 5) {
  if (!Array.isArray(rA) || !Array.isArray(rB) || rA.length === 0 || rB.length === 0) return false;
  const p = clampNum(pad, 0, 500, 5);
  const norm = (arr) => {
    const out = [];
    for (const seg of arr) {
      if (!Array.isArray(seg) || seg.length < 2) continue;
      const a = Number(seg[0]);
      const b = Number(seg[1]);
      if (!Number.isFinite(a) || !Number.isFinite(b)) continue;
      out.push(a <= b ? [a, b] : [b, a]);
    }
    out.sort((x, y) => (x[0] !== y[0] ? x[0] - y[0] : x[1] - y[1]));
    return out;
  };
  const a = norm(rA);
  const b = norm(rB);
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    const [s1, e1] = a[i];
    const [s2, e2] = b[j];
    if (s1 - p <= e2 && s2 - p <= e1) return true;
    if (e1 < s2 - p) i += 1;
    else j += 1;
  }
  return false;
}

/**
 * Detects explicit AI-attribution signals in PR bodies while ignoring negated disclaimers
 * in the same clause (e.g., "this is not generated with AI", "never generated with Copilot")
 * and preserving positive signals in a separate/contrasting clause
 * (e.g., "Not tested on Windows, but generated with Claude Code").
 */
export function hasAiBodySignal(body) {
  const text = String(body || '').slice(0, 4000);
  if (!text) return false;
  AI_BODY_GLOBAL_RE.lastIndex = 0;
  let m;
  while ((m = AI_BODY_GLOBAL_RE.exec(text)) !== null) {
    const before = text.slice(0, m.index);
    const clauses = before.split(AI_BODY_CLAUSE_SPLIT_RE);
    const clausePrefix = clauses[clauses.length - 1] || '';
    if (!AI_BODY_NEGATION_RE.test(clausePrefix)) {
      return true;
    }
    if (m[0].length === 0) AI_BODY_GLOBAL_RE.lastIndex += 1;
  }
  return false;
}

/**
 * Classifies a PR author/metadata into:
 * - dep_or_mirror_bot (excluded from coding-agent slop)
 * - coding_agent_bot (bot account / coding agent login)
 * - ai_agent_signal (human login with explicit AI attribution in PR body or agent branch)
 * - human_or_untagged
 */
export function classifyAuthor(pr, repoName = '') {
  const safePr = pr && typeof pr === 'object' ? pr : {};
  const login = String(safePr.user?.login || safePr.author || 'unknown');
  const userType = String(safePr.user?.type || safePr.author_type || 'User');
  const ref = String(safePr.head?.ref || safePr.branch || '');
  const body = String(safePr.body || '').slice(0, 4000);

  const isLegacyDepMachineAccount = /^(snyk-bot|renovate-bot|copybara-github)$/i.test(login);
  if (DEP_OR_MIRROR_BOT_RE.test(login) && (userType === 'Bot' || /\[bot\]$/i.test(login) || isLegacyDepMachineAccount)) {
    return { kind: 'dep_or_mirror_bot', signal: `mirror_dep:${login}` };
  }
  if (userType === 'Bot' || BOT_LOGIN_RE.test(login)) {
    return { kind: 'coding_agent_bot', signal: `login:${login}` };
  }
  if (hasAiBodySignal(body)) {
    return { kind: 'ai_agent_signal', signal: 'body:ai_attribution' };
  }

  // Guard against false positives when repo name itself matches agent keyword (e.g. openai/codex, anomalyco/opencode)
  const repoParts = String(repoName || '').toLowerCase().split('/');
  const repoSlug = repoParts[1] || '';
  const ownerSlug = repoParts[0] || '';
  const refMatch = ref.match(AI_REF_RE);
  if (refMatch) {
    const token = refMatch[2].toLowerCase();
    const matchesRepoIdentity =
      (repoSlug && (repoSlug === token || repoSlug.includes(token))) ||
      (ownerSlug && (ownerSlug === token || ownerSlug.includes(token)));
    if (!matchesRepoIdentity) {
      return { kind: 'ai_agent_signal', signal: `branch:${ref.slice(0, 80)}` };
    }
  }

  return { kind: 'human_or_untagged', signal: 'none' };
}

export function isNoiseFile(filename) {
  return NOISE_FILE_RE.test(String(filename || ''));
}

export function isCodingAgentClass(kind) {
  return kind === 'coding_agent_bot' || kind === 'ai_agent_signal';
}

export function isSafeGitHubUrl(url) {
  if (typeof url !== 'string') return false;
  if (/[()\s\[\]<>`"']/.test(url)) return false;
  return /^https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:\/(?:pull|issues|commit)\/[A-Za-z0-9_.-]+)?$/.test(url);
}

/**
 * Computes net human approvals by reducing reviews chronologically per reviewer login
 * to each reviewer's latest decisive state (APPROVED / CHANGES_REQUESTED / DISMISSED).
 */
export function countNetHumanApprovals(reviews, authorLogin) {
  if (!Array.isArray(reviews)) return { humanApprovals: null, botReviews: null };

  const ordered = reviews
    .filter((r) => r && typeof r === 'object')
    .map((r, idx) => ({
      review: r,
      idx,
      ts: Date.parse(r.submitted_at || r.created_at || '') || 0,
    }))
    .sort((a, b) => (a.ts !== b.ts ? a.ts - b.ts : a.idx - b.idx));

  const latestDecisionByHuman = new Map();
  const botReviewers = new Set();
  const safeAuthor = String(authorLogin || '').toLowerCase();

  for (const { review: r } of ordered) {
    const login = String(r.user?.login || r.author || '').trim();
    if (!login) continue;
    const isBot = r.user?.type === 'Bot' || BOT_LOGIN_RE.test(login) || DEP_OR_MIRROR_BOT_RE.test(login);
    if (isBot) {
      botReviewers.add(login.toLowerCase());
      continue;
    }
    if (login.toLowerCase() === safeAuthor) continue;

    const state = String(r.state || '').toUpperCase();
    if (state === 'APPROVED' || state === 'CHANGES_REQUESTED' || state === 'DISMISSED') {
      latestDecisionByHuman.set(login.toLowerCase(), state);
    }
  }

  let approvals = 0;
  for (const st of latestDecisionByHuman.values()) {
    if (st === 'APPROVED') approvals += 1;
  }
  return { humanApprovals: approvals, botReviews: botReviewers.size };
}

/**
 * Pure deterministic Observed-Sample + 7-day-floor Bounded Monthly CI/Reviewer Burn calculator
 * and composite Slop Index (0-100). Zero biased subsample scaling; sub-7d bursts are capped.
 */
export function computeBurnEstimate(reportMetrics, rawAssumptions = DEFAULT_COST_ASSUMPTIONS) {
  const assumptions = normalizeAssumptions(rawAssumptions);
  const sample = reportMetrics?.sample || {};
  const agent = reportMetrics?.agent_footprint || {};
  const forensics = reportMetrics?.forensics || {};

  const ciPerPr = assumptions.ciMinutesPerRun * assumptions.ciRunsPerPr * assumptions.ciCostPerMinUsd;
  const reviewPerPr = (assumptions.reviewerMinutesPerPr / 60) * assumptions.reviewerHourlyUsd;

  const totalFetched = Math.max(0, Number(sample.total_prs_fetched) || 0);
  const excludedMirrors = Math.max(0, Number(sample.excluded_dep_mirror_prs ?? agent.dep_or_mirror_bot_prs) || 0);
  const nonMirrorPrs =
    sample.non_mirror_prs !== undefined && sample.non_mirror_prs !== null
      ? Math.max(0, Number(sample.non_mirror_prs) || 0)
      : Math.max(0, totalFetched - excludedMirrors);
  const mirrorHeavy = Boolean(sample.mirror_heavy_sample) || (totalFetched > 0 && excludedMirrors >= totalFetched * 0.5);

  const rawWindowCandidate = sample.raw_window_days ?? sample.sample_window_days;
  const rawWindowDays =
    Number.isFinite(Number(rawWindowCandidate)) && Number(rawWindowCandidate) > 0
      ? clampNum(rawWindowCandidate, 0.1, MAX_WINDOW_DAYS, assumptions.windowDaysFallback)
      : assumptions.windowDaysFallback;
  const effectiveWindowDays = Math.max(MIN_EXTRAPOLATION_WINDOW_DAYS, rawWindowDays);
  const windowCapped = nonMirrorPrs > 0 && rawWindowDays < MIN_EXTRAPOLATION_WINDOW_DAYS;
  const smallSample = nonMirrorPrs > 0 && nonMirrorPrs < MIN_EXTRAPOLATION_SAMPLE_SIZE;
  const lowConfidenceExtrapolation = windowCapped || smallSample;
  const scaleFactor = round3(30 / effectiveWindowDays);
  const assumptionsSummary = `Estimate basis: CI $${assumptions.ciCostPerMinUsd.toFixed(3)}/min × ${assumptions.ciMinutesPerRun} min × ${assumptions.ciRunsPerPr} runs/PR, reviewer $${assumptions.reviewerHourlyUsd}/hr (${assumptions.reviewerMinutesPerPr} min/PR), ${assumptions.revertMultiplier}× rework multiplier · n=${nonMirrorPrs} PRs (${round1(rawWindowDays)}d, ${scaleFactor}× scale)`;

  if (nonMirrorPrs === 0 || (mirrorHeavy && nonMirrorPrs < 5)) {
    const verdict =
      totalFetched === 0
        ? 'No pull requests in sample'
        : excludedMirrors > 0
          ? 'Mirror-heavy sample (insufficient non-mirror PRs)'
          : 'Insufficient pull requests in sample';
    return {
      assumptions,
      is_estimate: true,
      sample_size_prs: nonMirrorPrs,
      small_sample: true,
      raw_window_days: round1(rawWindowDays),
      effective_window_days: round1(effectiveWindowDays),
      sample_window_days: round1(rawWindowDays),
      window_capped: false,
      low_confidence_window: true,
      low_confidence_extrapolation: true,
      extrapolation_warning: `Low-confidence estimate: insufficient non-mirror PR sample (n=${nonMirrorPrs} < ${MIN_EXTRAPOLATION_SAMPLE_SIZE} PRs); monthly extrapolation suppressed.`,
      assumptions_summary: assumptionsSummary,
      monthly_scale_factor: scaleFactor,
      monthly_prs_projected: Math.round(nonMirrorPrs * scaleFactor),
      ci_cost_per_pr_usd: round2(ciPerPr),
      reviewer_cost_per_pr_usd: round2(reviewPerPr),
      observed_rework_prs: 0,
      observed_sample_ci_abandoned_usd: 0,
      observed_sample_review_abandoned_usd: 0,
      observed_sample_rework_usd: 0,
      observed_sample_burn_usd: 0,
      wasted_abandoned_ci_usd_mo: 0,
      wasted_abandoned_review_usd_mo: 0,
      revert_thrash_cost_usd_mo: 0,
      total_monthly_burn_usd: 0,
      annual_burn_usd: 0,
      zombie_merges_per_month: null,
      zombie_unmeasured: true,
      zombie_low_sample: false,
      zombie_confidence_factor: 0,
      slop_renormalized_without_zombie: false,
      slop_index: null,
      grade: 'N/A',
      verdict,
      slop_components: { waste: 0, thrash: 0, reverts: 0, zombie: null },
    };
  }

  const closedUnmerged = Math.max(0, Number(sample.closed_unmerged_in_sample) || 0);
  const agentClosedUnmerged = Math.min(closedUnmerged, Math.max(0, Number(agent.agent_closed_unmerged) || 0));
  const humanClosedUnmerged = Math.max(0, closedUnmerged - agentClosedUnmerged);

  const explicitReverts = Math.max(0, Number(forensics.explicit_reverts) || 0);
  const churnedPrs = Math.max(0, Number(forensics.churned_pr_count) || 0);

  // Exact Set-union count of observed rework PRs (zero biased subsample scaling!)
  const observedReworkPrs =
    forensics.observed_rework_prs !== undefined && forensics.observed_rework_prs !== null
      ? Math.max(0, Number(forensics.observed_rework_prs) || 0)
      : Math.max(explicitReverts, churnedPrs);

  // Unscaled observed-sample dollars (directly tied to PRs in sample)
  const obsAbandonedCi = closedUnmerged * ciPerPr;
  const obsAbandonedReview =
    agentClosedUnmerged * (reviewPerPr * assumptions.agentAbandonedReviewWeight) +
    humanClosedUnmerged * (reviewPerPr * assumptions.humanAbandonedReviewWeight);
  const obsRework = observedReworkPrs * (ciPerPr + reviewPerPr) * assumptions.revertMultiplier;
  const obsTotalBurn = Math.max(0, obsAbandonedCi + obsAbandonedReview + obsRework);

  // Bounded monthly run-rate (7-day window floor => max 4.286x scale)
  const wastedAbandonedCiMo = obsAbandonedCi * scaleFactor;
  const wastedAbandonedReviewMo = obsAbandonedReview * scaleFactor;
  const revertThrashMo = obsRework * scaleFactor;
  const totalMonthlyBurn = Math.max(0, obsTotalBurn * scaleFactor);
  const annualBurn = totalMonthlyBurn * 12;

  const zombieSampleSize = Math.max(0, Number(forensics.zombie_green_sample_size) || 0);
  const zombieMeasured =
    zombieSampleSize > 0 && forensics.zombie_green_pct !== null && forensics.zombie_green_pct !== undefined;
  const zombiePct = zombieMeasured ? clampNum(forensics.zombie_green_pct, 0, 100, 0) : null;
  const mergedInSample = Math.max(0, Number(sample.merged_in_sample) || 0);
  const zombieMergesPerMonth = zombieMeasured ? Math.round(mergedInSample * (zombiePct / 100) * scaleFactor) : null;

  // Composite Slop Index (0..100), transparent weighted formula
  const overallAbandon = clampNum(agent.overall_abandon_rate, 0, 1, 0);
  const agentAbandon = clampNum(agent.agent_abandon_rate, 0, 1, 0);
  const effectiveWasteRate = Math.min(1, Math.max(overallAbandon, overallAbandon * 0.65 + agentAbandon * 0.35));

  const alpha = clampNum(forensics.endogenous_churn_alpha, 0, 1, 0);
  const revertDensity = Math.min(1, (explicitReverts / Math.max(1, nonMirrorPrs)) * 10);

  const compWaste = round1(effectiveWasteRate * 30);
  const compThrash = round1(Math.min(1, alpha * 2.5) * 25);
  const compReverts = round1(revertDensity * 20);

  // Small-n confidence damping for Zombie-Green (full 25pt weight requires n >= 10 merged diffs);
  // when 0 merged diffs exist (zombie_unmeasured), renormalize the 75 measured points to 0..100.
  const zombieConfidence = zombieMeasured
    ? round3(Math.min(1, zombieSampleSize / MIN_ZOMBIE_FULL_CONFIDENCE_SAMPLE))
    : 0;
  const zombieLowSample = zombieMeasured && zombieSampleSize < MIN_ZOMBIE_FULL_CONFIDENCE_SAMPLE;
  const compZombie = zombieMeasured ? round1((zombiePct / 100) * 25 * zombieConfidence) : null;
  const slopRenormalized = !zombieMeasured;

  const rawScore = slopRenormalized
    ? ((compWaste + compThrash + compReverts) / 75) * 100
    : compWaste + compThrash + compReverts + compZombie;
  const slopIndex = Math.min(100, Math.max(0, Math.round(rawScore)));

  let grade = 'A';
  let verdict = 'Tight Gate';
  if (slopIndex >= 70) {
    grade = 'F';
    verdict = 'Runaway Slop';
  } else if (slopIndex >= 50) {
    grade = 'D';
    verdict = 'High Burn';
  } else if (slopIndex >= 35) {
    grade = 'C';
    verdict = 'Leaking CI';
  } else if (slopIndex >= 20) {
    grade = 'B';
    verdict = 'Managed Drift';
  }

  let extrapolationWarning = null;
  if (smallSample && windowCapped) {
    extrapolationWarning = `Low-confidence estimate: small sample (n=${nonMirrorPrs} < ${MIN_EXTRAPOLATION_SAMPLE_SIZE} PRs) and short ${round1(rawWindowDays)}d window (<${MIN_EXTRAPOLATION_WINDOW_DAYS}d floor, capped ${scaleFactor}×); rely on observed sample waste rather than extrapolated monthly burn.`;
  } else if (smallSample) {
    extrapolationWarning = `Low-confidence estimate: small sample (n=${nonMirrorPrs} < ${MIN_EXTRAPOLATION_SAMPLE_SIZE} PRs over ${round1(rawWindowDays)}d); monthly extrapolation is directional only — rely on observed sample waste.`;
  } else if (windowCapped) {
    extrapolationWarning = `Low-confidence estimate: short ${round1(rawWindowDays)}d window (<${MIN_EXTRAPOLATION_WINDOW_DAYS}d floor, capped ${scaleFactor}× across n=${nonMirrorPrs} PRs); monthly extrapolation is directional only.`;
  }

  return {
    assumptions,
    is_estimate: true,
    sample_size_prs: nonMirrorPrs,
    small_sample: smallSample,
    raw_window_days: round1(rawWindowDays),
    effective_window_days: round1(effectiveWindowDays),
    sample_window_days: round1(rawWindowDays),
    window_capped: windowCapped,
    low_confidence_window: windowCapped,
    low_confidence_extrapolation: lowConfidenceExtrapolation,
    extrapolation_warning: extrapolationWarning,
    assumptions_summary: assumptionsSummary,
    monthly_scale_factor: scaleFactor,
    monthly_prs_projected: Math.round(nonMirrorPrs * scaleFactor),
    ci_cost_per_pr_usd: round2(ciPerPr),
    reviewer_cost_per_pr_usd: round2(reviewPerPr),
    observed_rework_prs: observedReworkPrs,
    observed_sample_ci_abandoned_usd: Math.round(obsAbandonedCi),
    observed_sample_review_abandoned_usd: Math.round(obsAbandonedReview),
    observed_sample_rework_usd: Math.round(obsRework),
    observed_sample_burn_usd: Math.round(obsTotalBurn),
    wasted_abandoned_ci_usd_mo: Math.round(wastedAbandonedCiMo),
    wasted_abandoned_review_usd_mo: Math.round(wastedAbandonedReviewMo),
    revert_thrash_cost_usd_mo: Math.round(revertThrashMo),
    total_monthly_burn_usd: Math.round(totalMonthlyBurn),
    annual_burn_usd: Math.round(annualBurn),
    zombie_merges_per_month: zombieMergesPerMonth,
    zombie_unmeasured: !zombieMeasured,
    zombie_low_sample: zombieLowSample,
    zombie_confidence_factor: zombieConfidence,
    slop_renormalized_without_zombie: slopRenormalized,
    slop_index: slopIndex,
    grade,
    verdict,
    slop_components: {
      waste: compWaste,
      thrash: compThrash,
      reverts: compReverts,
      zombie: compZombie,
    },
  };
}

/**
 * Pure forensic analyzer over repository metadata, PR list, and per-PR file/review details.
 *
 * @param {object} repoMeta - `{ full_name, stargazers_count, html_url, description, default_branch }`
 * @param {Array<object>} prs - GitHub PR objects
 * @param {object|Map} prDetailsMap - map of PR number -> `{ files: [...], reviews: [...] }`
 * @param {object} options - `{ assumptions, sourceMode, analyzedAtUtc }`
 */
function normalizeIsoTimestamp(val) {
  if (typeof val === 'string') {
    const trimmed = val.trim();
    if (/^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2}))?$/.test(trimmed)) {
      const ms = Date.parse(trimmed);
      if (Number.isFinite(ms)) return new Date(ms).toISOString();
    }
  }
  return new Date().toISOString();
}

export function analyzePrDataset(repoMeta, prs, prDetailsMap = {}, options = {}) {
  const safeMeta = repoMeta && typeof repoMeta === 'object' ? repoMeta : {};
  const repoFullName = sanitizeText(safeMeta.full_name || safeMeta.repo, 120, 'local/offline-dataset');
  const safePrs = Array.isArray(prs) ? prs.filter((p) => p && typeof p === 'object').slice(0, MAX_OFFLINE_PRS) : [];
  const assumptions = normalizeAssumptions(options.assumptions);
  const analyzedAtUtc = normalizeIsoTimestamp(options.analyzedAtUtc);
  const sourceMode = sanitizeText(options.sourceMode, 32, 'offline_json');

  const getDetail = (num) => {
    if (!prDetailsMap) return null;
    if (prDetailsMap instanceof Map) return prDetailsMap.get(num) || prDetailsMap.get(String(num)) || null;
    if (typeof prDetailsMap === 'object') return prDetailsMap[num] || prDetailsMap[String(num)] || null;
    return null;
  };

  const enrichedAll = safePrs.map((pr, index) => {
    const number = Math.max(0, Math.round(Number(pr.number) || index + 1));
    const auth = classifyAuthor(pr, repoFullName);
    const merged = Boolean(pr.merged_at || pr.merged === true);
    const state = String(pr.state || (merged ? 'closed' : 'open')).toLowerCase();
    const closedUnmerged = state === 'closed' && !merged;
    const rawUrl = String(pr.html_url || pr.url || '');
    const safeUrl = isSafeGitHubUrl(rawUrl)
      ? rawUrl
      : REPO_SLUG_RE.test(repoFullName)
        ? `https://github.com/${repoFullName}/pull/${number}`
        : '';

    const createdMs = Date.parse(pr.created_at || '');
    const mergedMs = Date.parse(pr.merged_at || '');
    const authorLogin = sanitizeText(pr.user?.login || pr.author, 80, 'unknown');

    const detail = getDetail(number) || (Array.isArray(pr.files) ? { files: pr.files, reviews: pr.reviews } : null);
    let files = [];
    let humanApprovals = null;
    let botReviews = null;

    if (detail && Array.isArray(detail.files)) {
      files = detail.files
        .slice(0, MAX_FILES_PER_PR)
        .filter((f) => f && typeof f.filename === 'string' && !isNoiseFile(f.filename))
        .map((f) => ({
          filename: sanitizeText(f.filename, 260, ''),
          additions: Math.max(0, Number(f.additions) || 0),
          deletions: Math.max(0, Number(f.deletions) || 0),
          hunks: Array.isArray(f.hunks) ? f.hunks.slice(0, 200) : parseHunkRanges(f.patch),
        }))
        .filter((f) => Boolean(f.filename));
    }

    if (detail && Array.isArray(detail.reviews)) {
      const counts = countNetHumanApprovals(detail.reviews, authorLogin);
      humanApprovals = counts.humanApprovals;
      botReviews = counts.botReviews;
    } else if (typeof pr.human_approvals === 'number' && Number.isFinite(pr.human_approvals)) {
      humanApprovals = Math.max(0, Math.round(pr.human_approvals));
      botReviews = Math.max(0, Math.round(Number(pr.bot_reviews) || 0));
    }

    const title = sanitizeText(pr.title, 220, `(PR #${number})`);

    return {
      number,
      title,
      url: safeUrl,
      author: authorLogin,
      author_type: sanitizeText(pr.user?.type || pr.author_type, 32, 'User'),
      agent_class: auth.kind,
      agent_signal: auth.signal,
      branch: sanitizeText(pr.head?.ref || pr.branch, 120, ''),
      state,
      merged,
      closed_unmerged: closedUnmerged,
      created_at: typeof pr.created_at === 'string' ? pr.created_at : null,
      merged_at: typeof pr.merged_at === 'string' ? pr.merged_at : null,
      updated_at: typeof pr.updated_at === 'string' ? pr.updated_at : null,
      created_ms: Number.isFinite(createdMs) ? createdMs : null,
      merged_ms: Number.isFinite(mergedMs) ? mergedMs : null,
      is_revert: REVERT_RE.test(title),
      is_fix_like: FIX_TITLE_RE.test(title),
      files,
      human_approvals: humanApprovals,
      bot_reviews: botReviews,
    };
  });

  // Separate dependency/mirror bots (Dependabot, Renovate, Copybara, Mergify, etc.)
  // before computing hunk-overlap thrash, abandon rates, reverts, or burn figures.
  const depMirrorPrs = enrichedAll.filter((p) => p.agent_class === 'dep_or_mirror_bot');
  const activePrs = enrichedAll.filter((p) => p.agent_class !== 'dep_or_mirror_bot');
  const totalFetched = enrichedAll.length;
  const nonMirrorCount = activePrs.length;
  const mirrorHeavySample = totalFetched > 0 && depMirrorPrs.length >= totalFetched * 0.5;

  // Compute observed sample window strictly from created_at (fallback merged_at) — NEVER updated_at
  const windowPool = activePrs.length >= 2 ? activePrs : enrichedAll;
  const validTimes = windowPool
    .map((p) => (p.created_ms !== null ? p.created_ms : p.merged_ms))
    .filter((t) => Number.isFinite(t))
    .sort((a, b) => a - b);

  let rawWindowDays = assumptions.windowDaysFallback;
  if (validTimes.length >= 2) {
    const spanDays = (validTimes[validTimes.length - 1] - validTimes[0]) / (24 * 3600 * 1000);
    rawWindowDays = clampNum(spanDays, 0.1, MAX_WINDOW_DAYS, assumptions.windowDaysFallback);
  }
  const windowCapped = nonMirrorCount > 0 && rawWindowDays < MIN_EXTRAPOLATION_WINDOW_DAYS;

  const detailedAllActive = activePrs.filter((p) => p.files.length > 0);
  // 48h exact hunk-overlap thrashing: strictly MERGED non-mirror PRs ordered by merged_at
  const detailedMergedForThrash = detailedAllActive
    .filter((p) => p.merged && p.merged_ms !== null)
    .sort((a, b) => a.merged_ms - b.merged_ms || a.number - b.number);
  const WINDOW_MS = 48 * 3600 * 1000;

  const hunkOscillations = [];
  const fileTouchCounts = new Map();
  const churnedPrNums = new Set();

  for (const pr of detailedAllActive) {
    for (const f of pr.files) {
      fileTouchCounts.set(f.filename, (fileTouchCounts.get(f.filename) || 0) + 1);
    }
  }

  let pairwiseChecks = 0;
  let hunkOps = 0;
  for (let i = 0; i < detailedMergedForThrash.length && pairwiseChecks < MAX_HUNK_PAIRWISE_CHECKS && hunkOps < MAX_HUNK_OPS; i++) {
    const a = detailedMergedForThrash[i];
    const mapA = new Map(a.files.map((f) => [f.filename, f.hunks]));
    for (let j = i + 1; j < detailedMergedForThrash.length; j++) {
      pairwiseChecks += 1;
      if (pairwiseChecks > MAX_HUNK_PAIRWISE_CHECKS || hunkOps >= MAX_HUNK_OPS) break;
      const b = detailedMergedForThrash[j];
      if (a.number === b.number) continue;
      const dtMs = b.merged_ms - a.merged_ms;
      if (dtMs < 0) continue;
      if (dtMs > WINDOW_MS) break;

      const overlapFiles = [];
      let hunkHit = false;
      for (const fb of b.files) {
        if (mapA.has(fb.filename)) {
          const hA = mapA.get(fb.filename);
          hunkOps += (Array.isArray(hA) ? hA.length : 0) + (Array.isArray(fb.hunks) ? fb.hunks.length : 0) + 1;
          if (hunkOps > MAX_HUNK_OPS) break;
          const hit = hunksOverlap(hA, fb.hunks, 5);
          if (hit) hunkHit = true;
          overlapFiles.push({ file: fb.filename, hunk_overlap: hit });
        }
      }

      if (overlapFiles.length > 0 && hunkHit && (b.is_fix_like || b.is_revert)) {
        const sameAuthor = a.author === b.author;
        const involvesAgent = isCodingAgentClass(a.agent_class) || isCodingAgentClass(b.agent_class);
        hunkOscillations.push({
          pr_a: a.number,
          pr_b: b.number,
          url_a: a.url,
          url_b: b.url,
          title_a: a.title,
          title_b: b.title,
          author_a: a.author,
          author_b: b.author,
          same_author: sameAuthor,
          involves_agent: involvesAgent,
          dt_hours: round2(dtMs / 3600000),
          hunk_overlap: true,
          overlapping_files: overlapFiles.filter((f) => f.hunk_overlap).slice(0, 5),
        });
        churnedPrNums.add(b.number);
      }
    }
  }

  const mergedPrs = activePrs.filter((p) => p.merged);
  const closedUnmergedPrs = activePrs.filter((p) => p.closed_unmerged);
  const openPrs = activePrs.filter((p) => p.state === 'open');
  const agentPrs = activePrs.filter((p) => isCodingAgentClass(p.agent_class));
  const agentMerged = agentPrs.filter((p) => p.merged);
  const agentAbandoned = agentPrs.filter((p) => p.closed_unmerged);
  const reverts = activePrs.filter((p) => p.is_revert);

  const observedReworkSet = new Set([...reverts.map((r) => r.number), ...churnedPrNums]);

  // Bot login frequency breakdown
  const botCounts = new Map();
  for (const p of agentPrs) {
    const key = p.agent_class === 'coding_agent_bot' ? p.author : `${p.author} (${p.agent_signal.split(':')[0]})`;
    botCounts.set(key, (botCounts.get(key) || 0) + 1);
  }
  const topBotLogins = [...botCounts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5)
    .map(([label, count]) => ({ label, count }));

  const detailedMergedWithReviews = detailedAllActive.filter((p) => p.merged && p.human_approvals !== null);
  const zombieGreenMerged = detailedMergedWithReviews.filter((p) => p.human_approvals === 0);
  const agentDetailedMerged = detailedMergedWithReviews.filter((p) => isCodingAgentClass(p.agent_class));
  const agentZombieGreen = agentDetailedMerged.filter((p) => p.human_approvals === 0);

  const alphaEndogenous =
    detailedMergedForThrash.length > 0 ? round3(churnedPrNums.size / detailedMergedForThrash.length) : 0;
  const decidedAll = mergedPrs.length + closedUnmergedPrs.length;
  const wasteRateAll = decidedAll > 0 ? round3(closedUnmergedPrs.length / decidedAll) : 0;
  const decidedAgent = agentMerged.length + agentAbandoned.length;
  const wasteRateAgent = decidedAgent > 0 ? round3(agentAbandoned.length / decidedAgent) : 0;

  const grossMerged = detailedMergedWithReviews.length;
  const revertOrChurnedMerged = detailedMergedWithReviews.filter((p) => p.is_revert || churnedPrNums.has(p.number)).length;
  const netEffectiveMerged = Math.max(0, grossMerged - revertOrChurnedMerged);
  const netRatio = grossMerged > 0 ? round3(netEffectiveMerged / grossMerged) : null;

  const hotspotFiles = [...fileTouchCounts.entries()]
    .filter(([, count]) => count >= 2)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    .map(([file, touches]) => ({ file, touches }));

  const repoHtmlUrl = isSafeGitHubUrl(safeMeta.html_url)
    ? safeMeta.html_url
    : REPO_SLUG_RE.test(repoFullName)
      ? `https://github.com/${repoFullName}`
      : '';

  const baseReport = {
    repo: repoFullName,
    stars: Math.max(0, Math.round(Number(safeMeta.stargazers_count ?? safeMeta.stars) || 0)),
    html_url: repoHtmlUrl,
    description: sanitizeText(safeMeta.description, 220, ''),
    default_branch: sanitizeText(safeMeta.default_branch, 80, 'main'),
    analyzed_at_utc: analyzedAtUtc,
    source_mode: sourceMode,
    sample: {
      total_prs_fetched: totalFetched,
      non_mirror_prs: nonMirrorCount,
      excluded_dep_mirror_prs: depMirrorPrs.length,
      mirror_heavy_sample: mirrorHeavySample,
      detailed_prs_with_diffs: detailedAllActive.length,
      detailed_merged_with_diffs: detailedMergedForThrash.length,
      merged_in_sample: mergedPrs.length,
      closed_unmerged_in_sample: closedUnmergedPrs.length,
      open_in_sample: openPrs.length,
      raw_window_days: round1(rawWindowDays),
      sample_window_days: round1(rawWindowDays),
      window_capped: windowCapped,
      low_confidence_window: windowCapped,
    },
    agent_footprint: {
      agent_or_bot_prs: agentPrs.length,
      agent_share_pct: nonMirrorCount > 0 ? round1((agentPrs.length / nonMirrorCount) * 100) : 0,
      coding_agent_bot_prs: activePrs.filter((p) => p.agent_class === 'coding_agent_bot').length,
      ai_attributed_prs: activePrs.filter((p) => p.agent_class === 'ai_agent_signal').length,
      dep_or_mirror_bot_prs: depMirrorPrs.length,
      agent_merged: agentMerged.length,
      agent_closed_unmerged: agentAbandoned.length,
      agent_abandon_rate: wasteRateAgent,
      overall_abandon_rate: wasteRateAll,
      top_bot_logins: topBotLogins,
    },
    forensics: {
      explicit_reverts: reverts.length,
      revert_prs: reverts.slice(0, 8).map((r) => ({
        number: r.number,
        title: r.title,
        author: r.author,
        url: r.url,
        merged: r.merged,
      })),
      oscillation_pairs_48h: hunkOscillations.length,
      exact_hunk_overlap_pairs_48h: hunkOscillations.length,
      churned_pr_count: churnedPrNums.size,
      observed_rework_prs: observedReworkSet.size,
      endogenous_churn_alpha: alphaEndogenous,
      zombie_green_unreviewed_merged: zombieGreenMerged.length,
      zombie_green_sample_size: detailedMergedWithReviews.length,
      zombie_green_pct:
        detailedMergedWithReviews.length > 0
          ? round1((zombieGreenMerged.length / detailedMergedWithReviews.length) * 100)
          : null,
      agent_zombie_green_count: agentZombieGreen.length,
      agent_zombie_green_sample: agentDetailedMerged.length,
      gross_merged_detailed: grossMerged,
      net_effective_merged: netEffectiveMerged,
      net_to_gross_ratio: netRatio,
    },
    thrashing_file_hotspots: hotspotFiles,
    top_hunk_oscillations: hunkOscillations.slice(0, 8),
    abandoned_agent_prs: agentAbandoned.slice(0, 8).map((p) => ({
      number: p.number,
      title: p.title,
      author: p.author,
      url: p.url,
      signal: p.agent_signal,
      created_at: p.created_at,
    })),
  };

  baseReport.burn = computeBurnEstimate(baseReport, assumptions);
  return baseReport;
}

function sanitizePrebuiltReport(raw, assumptions) {
  const safeRepo = sanitizeText(raw.repo, 120, 'local/offline-dataset');
  const s = raw.sample && typeof raw.sample === 'object' ? raw.sample : {};
  const a = raw.agent_footprint && typeof raw.agent_footprint === 'object' ? raw.agent_footprint : {};
  const fo = raw.forensics && typeof raw.forensics === 'object' ? raw.forensics : {};

  const totalFetched = Math.max(0, Math.round(Number(s.total_prs_fetched) || 0));
  const excludedMirrors = Math.max(0, Math.round(Number(s.excluded_dep_mirror_prs ?? a.dep_or_mirror_bot_prs) || 0));
  const nonMirrorPrs =
    s.non_mirror_prs !== undefined && s.non_mirror_prs !== null
      ? Math.max(0, Math.round(Number(s.non_mirror_prs) || 0))
      : Math.max(0, totalFetched - excludedMirrors);
  const rawWindowCandidate = s.raw_window_days ?? s.sample_window_days;
  const rawWindow =
    rawWindowCandidate !== null &&
    rawWindowCandidate !== undefined &&
    rawWindowCandidate !== '' &&
    Number.isFinite(Number(rawWindowCandidate)) &&
    Number(rawWindowCandidate) > 0
      ? clampNum(rawWindowCandidate, 0.1, MAX_WINDOW_DAYS, assumptions.windowDaysFallback)
      : assumptions.windowDaysFallback;
  const zombieSample = Math.max(0, Math.round(Number(fo.zombie_green_sample_size) || 0));
  const zombiePct =
    zombieSample > 0 && fo.zombie_green_pct !== null && fo.zombie_green_pct !== undefined
      ? clampNum(fo.zombie_green_pct, 0, 100, 0)
      : null;

  const clean = {
    repo: safeRepo,
    stars: Math.max(0, Math.round(Number(raw.stars) || 0)),
    html_url: isSafeGitHubUrl(raw.html_url) ? raw.html_url : '',
    description: sanitizeText(raw.description, 220, ''),
    default_branch: sanitizeText(raw.default_branch, 80, 'main'),
    analyzed_at_utc: normalizeIsoTimestamp(raw.analyzed_at_utc),
    source_mode: 'offline_json',
    sample: {
      total_prs_fetched: totalFetched,
      non_mirror_prs: nonMirrorPrs,
      excluded_dep_mirror_prs: excludedMirrors,
      mirror_heavy_sample: Boolean(s.mirror_heavy_sample) || (totalFetched > 0 && excludedMirrors >= totalFetched * 0.5),
      detailed_prs_with_diffs: Math.max(0, Math.round(Number(s.detailed_prs_with_diffs) || 0)),
      detailed_merged_with_diffs: Math.max(0, Math.round(Number(s.detailed_merged_with_diffs ?? zombieSample) || 0)),
      merged_in_sample: Math.max(0, Math.round(Number(s.merged_in_sample) || 0)),
      closed_unmerged_in_sample: Math.max(0, Math.round(Number(s.closed_unmerged_in_sample) || 0)),
      open_in_sample: Math.max(0, Math.round(Number(s.open_in_sample) || 0)),
      raw_window_days: round1(rawWindow),
      sample_window_days: round1(rawWindow),
      window_capped: nonMirrorPrs > 0 && rawWindow < MIN_EXTRAPOLATION_WINDOW_DAYS,
      low_confidence_window: nonMirrorPrs > 0 && rawWindow < MIN_EXTRAPOLATION_WINDOW_DAYS,
    },
    agent_footprint: {
      agent_or_bot_prs: Math.max(0, Math.round(Number(a.agent_or_bot_prs) || 0)),
      agent_share_pct: clampNum(a.agent_share_pct, 0, 100, 0),
      coding_agent_bot_prs: Math.max(0, Math.round(Number(a.coding_agent_bot_prs) || 0)),
      ai_attributed_prs: Math.max(0, Math.round(Number(a.ai_attributed_prs) || 0)),
      dep_or_mirror_bot_prs: excludedMirrors,
      agent_merged: Math.max(0, Math.round(Number(a.agent_merged) || 0)),
      agent_closed_unmerged: Math.max(0, Math.round(Number(a.agent_closed_unmerged) || 0)),
      agent_abandon_rate: clampNum(a.agent_abandon_rate, 0, 1, 0),
      overall_abandon_rate: clampNum(a.overall_abandon_rate, 0, 1, 0),
      top_bot_logins: Array.isArray(a.top_bot_logins)
        ? a.top_bot_logins.slice(0, 5).map((item) => ({
            label: sanitizeText(item?.label, 80, 'bot'),
            count: Math.max(0, Math.round(Number(item?.count) || 0)),
          }))
        : [],
    },
    forensics: {
      explicit_reverts: Math.max(0, Math.round(Number(fo.explicit_reverts) || 0)),
      revert_prs: Array.isArray(fo.revert_prs)
        ? fo.revert_prs.slice(0, 8).map((r) => ({
            number: Math.max(0, Math.round(Number(r?.number) || 0)),
            title: sanitizeText(r?.title, 220, ''),
            author: sanitizeText(r?.author, 80, 'unknown'),
            url: isSafeGitHubUrl(r?.url) ? r.url : '',
            merged: Boolean(r?.merged),
          }))
        : [],
      oscillation_pairs_48h: Math.max(
        0,
        Math.round(Number(fo.oscillation_pairs_48h ?? fo.exact_hunk_overlap_pairs_48h) || 0)
      ),
      exact_hunk_overlap_pairs_48h: Math.max(0, Math.round(Number(fo.exact_hunk_overlap_pairs_48h) || 0)),
      churned_pr_count: Math.max(0, Math.round(Number(fo.churned_pr_count) || 0)),
      observed_rework_prs: Math.max(
        0,
        Math.round(Number(fo.observed_rework_prs ?? Math.max(Number(fo.explicit_reverts) || 0, Number(fo.churned_pr_count) || 0)) || 0)
      ),
      endogenous_churn_alpha: clampNum(fo.endogenous_churn_alpha, 0, 1, 0),
      zombie_green_unreviewed_merged: Math.max(0, Math.round(Number(fo.zombie_green_unreviewed_merged) || 0)),
      zombie_green_sample_size: zombieSample,
      zombie_green_pct: zombiePct,
      agent_zombie_green_count: Math.max(0, Math.round(Number(fo.agent_zombie_green_count) || 0)),
      agent_zombie_green_sample: Math.max(0, Math.round(Number(fo.agent_zombie_green_sample) || 0)),
      gross_merged_detailed: Math.max(0, Math.round(Number(fo.gross_merged_detailed) || 0)),
      net_effective_merged: Math.max(0, Math.round(Number(fo.net_effective_merged) || 0)),
      net_to_gross_ratio:
        fo.net_to_gross_ratio !== null && fo.net_to_gross_ratio !== undefined && Number.isFinite(Number(fo.net_to_gross_ratio))
          ? clampNum(fo.net_to_gross_ratio, 0, 1, 1)
          : null,
    },
    thrashing_file_hotspots: Array.isArray(raw.thrashing_file_hotspots)
      ? raw.thrashing_file_hotspots
          .slice(0, 8)
          .map((h) => ({
            file: sanitizeText(h?.file, 260, ''),
            touches: Math.max(0, Math.round(Number(h?.touches) || 0)),
          }))
          .filter((h) => Boolean(h.file))
      : [],
    top_hunk_oscillations: Array.isArray(raw.top_hunk_oscillations)
      ? raw.top_hunk_oscillations.slice(0, 8).map((p) => ({
          pr_a: Math.max(0, Math.round(Number(p?.pr_a) || 0)),
          pr_b: Math.max(0, Math.round(Number(p?.pr_b) || 0)),
          url_a: isSafeGitHubUrl(p?.url_a) ? p.url_a : '',
          url_b: isSafeGitHubUrl(p?.url_b) ? p.url_b : '',
          title_a: sanitizeText(p?.title_a, 220, ''),
          title_b: sanitizeText(p?.title_b, 220, ''),
          author_a: sanitizeText(p?.author_a, 80, 'unknown'),
          author_b: sanitizeText(p?.author_b, 80, 'unknown'),
          same_author: Boolean(p?.same_author),
          involves_agent: Boolean(p?.involves_agent),
          dt_hours: Math.max(0, round2(Number(p?.dt_hours) || 0)),
          hunk_overlap: Boolean(p?.hunk_overlap),
          overlapping_files: Array.isArray(p?.overlapping_files)
            ? p.overlapping_files.slice(0, 5).map((f) => ({
                file: sanitizeText(f?.file, 260, ''),
                hunk_overlap: Boolean(f?.hunk_overlap),
              }))
            : [],
        }))
      : [],
    abandoned_agent_prs: Array.isArray(raw.abandoned_agent_prs)
      ? raw.abandoned_agent_prs.slice(0, 8).map((p) => ({
          number: Math.max(0, Math.round(Number(p?.number) || 0)),
          title: sanitizeText(p?.title, 220, ''),
          author: sanitizeText(p?.author, 80, 'unknown'),
          url: isSafeGitHubUrl(p?.url) ? p.url : '',
          signal: sanitizeText(p?.signal, 80, ''),
          created_at: typeof p?.created_at === 'string' ? sanitizeText(p.created_at, 40, '') : null,
        }))
      : [],
  };

  if (raw.scan_completeness && typeof raw.scan_completeness === 'object') {
    const sc = raw.scan_completeness;
    const requested = Math.max(0, Math.round(Number(sc.requested_detail_prs) || 0));
    const fetched = Math.max(0, Math.round(Number(sc.fetched_detail_prs) || 0));
    const failed = Math.max(0, Math.round(Number(sc.failed_detail_prs) || 0));
    const skipped = Math.max(0, Math.round(Number(sc.skipped_detail_prs) || 0));
    const truncated = Math.max(0, Math.round(Number(sc.truncated_pagination_prs) || 0));
    const rateLimited = Boolean(sc.rate_limited);
    const partial = Boolean(sc.partial || sc.incomplete) || failed > 0 || skipped > 0 || truncated > 0 || rateLimited;
    const reasons = Array.isArray(sc.failure_reasons)
      ? sc.failure_reasons.slice(0, 10).map((r) => sanitizeText(r, 40, '')).filter(Boolean)
      : [];
    clean.scan_completeness = {
      status: partial ? 'partial' : 'complete',
      partial,
      incomplete: partial,
      requested_detail_prs: requested,
      fetched_detail_prs: fetched,
      failed_detail_prs: failed,
      skipped_detail_prs: skipped,
      truncated_pagination_prs: truncated,
      rate_limited: rateLimited,
      failure_reasons: reasons,
      warning: partial
        ? sanitizeText(
            sc.warning,
            260,
            `Partial scan (incomplete): fetched details for ${fetched}/${requested} PRs (${failed} failed, ${skipped} skipped).`
          )
        : null,
    };
  }

  clean.burn = computeBurnEstimate(clean, assumptions);
  return clean;
}

/**
 * Normalizes various offline JSON formats into a sanitized PRBurn report without any network calls.
 */
export function parseOfflinePayload(rawInput, rawAssumptions = DEFAULT_COST_ASSUMPTIONS) {
  const assumptions = normalizeAssumptions(rawAssumptions);
  let parsed = rawInput;
  if (typeof rawInput === 'string') {
    const trimmed = rawInput.trim();
    if (!trimmed) throw new Error('Empty JSON input. Drop a GitHub PR export JSON file or paste JSON.');
    if (trimmed.length > 15 * 1024 * 1024) {
      throw new Error('Offline payload exceeds 15 MB browser limit.');
    }
    parsed = JSON.parse(trimmed);
  }

  if (!parsed || typeof parsed !== 'object') {
    throw new Error('JSON must be an array of GitHub pull requests or an object containing a prs/pulls array.');
  }

  // Case 1: Already a PRBurn report object -> strict allowlist sanitization
  if (typeof parsed.repo === 'string' && parsed.sample && parsed.forensics && parsed.agent_footprint) {
    return sanitizePrebuiltReport(parsed, assumptions);
  }

  // Case 2: PRBurn benchmarks bundle -> sanitize first repo
  if (Array.isArray(parsed.repos) && parsed.repos.length > 0 && parsed.repos[0]?.forensics) {
    return sanitizePrebuiltReport(parsed.repos[0], assumptions);
  }

  // Case 3: Raw array of GitHub PR objects
  if (Array.isArray(parsed)) {
    if (parsed.length > MAX_OFFLINE_PRS) {
      throw new Error(`Offline PR array exceeds the ${MAX_OFFLINE_PRS} PR safety limit (got ${parsed.length}). Split into a smaller slice.`);
    }
    const inferredRepo =
      parsed[0]?.base?.repo?.full_name ||
      parsed[0]?.head?.repo?.full_name ||
      'local/offline-prs';
    return analyzePrDataset(
      { full_name: inferredRepo, stargazers_count: parsed[0]?.base?.repo?.stargazers_count || 0 },
      parsed,
      {},
      { assumptions, sourceMode: 'offline_json' }
    );
  }

  // Case 4: Structured bundle { repo, prs|pulls, details }
  const prList = Array.isArray(parsed.prs)
    ? parsed.prs
    : Array.isArray(parsed.pulls)
      ? parsed.pulls
      : Array.isArray(parsed.items)
        ? parsed.items
        : null;

  if (!prList) {
    throw new Error('Unrecognized JSON schema. Expected a GitHub PR array, { repo, prs, details }, or a PRBurn report.');
  }
  if (prList.length > MAX_OFFLINE_PRS) {
    throw new Error(`Offline PR bundle exceeds the ${MAX_OFFLINE_PRS} PR safety limit (got ${prList.length}). Split into a smaller slice.`);
  }

  const repoMeta =
    parsed.repoMeta && typeof parsed.repoMeta === 'object'
      ? parsed.repoMeta
      : {
          full_name: typeof parsed.repo === 'string' ? parsed.repo : prList[0]?.base?.repo?.full_name || 'local/offline-prs',
          stargazers_count: Number(parsed.stars) || 0,
        };

  return analyzePrDataset(repoMeta, prList, parsed.details || parsed.prDetails || {}, {
    assumptions,
    sourceMode: 'offline_json',
  });
}

async function runWithPool(items, concurrency, fn) {
  const results = new Array(items.length);
  let idx = 0;
  async function worker() {
    while (idx < items.length) {
      const i = idx++;
      results[i] = await fn(items[i], i);
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, items.length) }, worker));
  return results;
}

/**
 * Live client-side GitHub REST API forensic scan.
 * Runs directly from browser (or Node) against https://api.github.com.
 * Optional PAT is passed strictly in memory — never persisted by this module.
 */
export async function fetchGitHubRepoForensics(repoInput, options = {}) {
  const check = validateRepoSlug(repoInput);
  if (!check.valid) {
    throw new Error(check.error);
  }

  const fetchImpl = options.fetchImpl || globalThis.fetch;
  if (typeof fetchImpl !== 'function') {
    throw new Error('Standard fetch API is unavailable in this environment.');
  }

  const token = typeof options.token === 'string' ? options.token.trim() : '';
  const prLimit = clampNum(options.prLimit, 5, 100, token ? 50 : 30);
  // Keep unauthenticated scans safely within 60 req/hr (1 repo + 1 pulls + 10*2 = 22 calls)
  const detailLimit = clampNum(options.detailLimit, 0, 40, token ? 20 : 10);
  const onProgress = typeof options.onProgress === 'function' ? options.onProgress : () => {};
  const signal = options.signal;

  const headers = {
    Accept: 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28',
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  const rateLimit = { remaining: null, limit: null, resetUtc: null };

  async function ghGet(pathSuffix) {
    const url = `https://api.github.com/${pathSuffix}`;
    const res = await fetchImpl(url, { headers, signal });
    const rem = res.headers?.get?.('x-ratelimit-remaining');
    const lim = res.headers?.get?.('x-ratelimit-limit');
    const rst = res.headers?.get?.('x-ratelimit-reset');
    if (rem !== null && rem !== undefined) rateLimit.remaining = Number(rem);
    if (lim !== null && lim !== undefined) rateLimit.limit = Number(lim);
    if (rst !== null && rst !== undefined && Number.isFinite(Number(rst))) {
      rateLimit.resetUtc = new Date(Number(rst) * 1000).toISOString();
    }

    if (res.status === 404) {
      const err = new Error(
        `Repository "${check.slug}" not found or private. Check the owner/repo spelling or supply a read-only token in memory.`
      );
      err.code = 'HTTP_ERROR';
      err.status = res.status;
      throw err;
    }
    if (res.status === 401) {
      const err = new Error('GitHub rejected the token (401 Unauthorized). Clear the token or use a valid read-only PAT.');
      err.code = 'HTTP_ERROR';
      err.status = res.status;
      throw err;
    }
    if (res.status === 403 || res.status === 429) {
      const resetNote = rateLimit.resetUtc ? ` Resets at ${rateLimit.resetUtc.slice(11, 19)} UTC.` : '';
      const err = new Error(
        `GitHub API rate limit reached (${res.status}).${resetNote} Add a temporary read-only GitHub token in memory (5,000 req/hr) or use the Offline JSON Analyzer below.`
      );
      err.code = 'RATE_LIMIT';
      err.status = res.status;
      err.rateLimit = { ...rateLimit };
      throw err;
    }
    if (!res.ok) {
      const err = new Error(`GitHub API returned HTTP ${res.status} for ${pathSuffix}.`);
      err.code = 'HTTP_ERROR';
      err.status = res.status;
      throw err;
    }
    return res.json();
  }

  onProgress(`Fetching repository metadata for ${check.slug}...`);
  const repoMeta = await ghGet(`repos/${check.owner}/${check.repo}`);

  onProgress(`Fetching latest ${prLimit} decided pull requests...`);
  const prs = await ghGet(
    `repos/${check.owner}/${check.repo}/pulls?state=closed&sort=created&direction=desc&per_page=${prLimit}`
  );

  const prArray = Array.isArray(prs) ? prs : [];
  // Exclude dep/mirror bots; sample most recent merged PRs purely chronologically (zero AI/revert selection bias)
  const nonMirrorPrs = prArray.filter((p) => classifyAuthor(p, check.slug).kind !== 'dep_or_mirror_bot');
  const prioritized = [
    ...nonMirrorPrs.filter((p) => Boolean(p.merged_at)),
    ...nonMirrorPrs.filter((p) => !p.merged_at),
  ];

  // Deduplicate by PR number and cap to detailLimit
  const seen = new Set();
  const detailTargets = [];
  for (const p of prioritized) {
    if (seen.has(p.number)) continue;
    seen.add(p.number);
    detailTargets.push(p);
    if (detailTargets.length >= detailLimit) break;
  }

  async function ghGetPaginated(basePath, maxPages = 3) {
    const combined = [];
    let truncated = false;
    let hitRateReserve = false;
    for (let page = 1; page <= maxPages; page++) {
      if (page > 1 && rateLimit.remaining !== null && rateLimit.remaining <= 2) {
        truncated = true;
        hitRateReserve = true;
        break;
      }
      const sep = basePath.includes('?') ? '&' : '?';
      const batch = await ghGet(`${basePath}${sep}per_page=100&page=${page}`);
      if (!Array.isArray(batch)) break;
      combined.push(...batch);
      if (batch.length < 100) break;
      if (page === maxPages) {
        truncated = true;
      }
    }
    return { items: combined, truncated, hitRateReserve };
  }

  const detailsMap = {};
  let completed = 0;
  let fetchedDetailPrs = 0;
  let failedDetailPrs = 0;
  let skippedDetailPrs = 0;
  let truncatedPaginationPrs = 0;
  let rateLimited = false;
  let rateLimitHit = false;
  const failureReasons = new Set();

  await runWithPool(detailTargets, 4, async (pr) => {
    if (signal?.aborted) {
      const abortErr = new Error('Scan aborted');
      abortErr.name = 'AbortError';
      throw abortErr;
    }
    // Stop early if rate limit is nearly exhausted or already triggered so the scan still returns with an explicit partial warning
    if (rateLimitHit || (rateLimit.remaining !== null && rateLimit.remaining <= 2)) {
      skippedDetailPrs += 1;
      rateLimited = true;
      if (!rateLimitHit) failureReasons.add('RATE_LIMIT_RESERVE');
      completed += 1;
      onProgress(`Inspecting PR diffs & reviews (${completed}/${detailTargets.length})...`);
      return;
    }
    try {
      const [filesRes, reviewsRes] = await Promise.all([
        ghGetPaginated(`repos/${check.owner}/${check.repo}/pulls/${pr.number}/files`, 3),
        ghGetPaginated(`repos/${check.owner}/${check.repo}/pulls/${pr.number}/reviews`, 3),
      ]);
      detailsMap[pr.number] = { files: filesRes.items, reviews: reviewsRes.items };
      fetchedDetailPrs += 1;
      if (filesRes.truncated || reviewsRes.truncated) {
        truncatedPaginationPrs += 1;
        failureReasons.add('PAGINATION_TRUNCATED');
        if (filesRes.hitRateReserve || reviewsRes.hitRateReserve) {
          rateLimited = true;
          failureReasons.add('RATE_LIMIT_RESERVE');
        }
      }
    } catch (e) {
      if ((e && e.name === 'AbortError') || signal?.aborted) {
        throw e;
      }
      failedDetailPrs += 1;
      if (e && e.code === 'RATE_LIMIT') {
        rateLimitHit = true;
        rateLimited = true;
        failureReasons.add(e.status === 429 ? 'HTTP_429_RATE_LIMIT' : 'HTTP_403_RATE_LIMIT');
      } else if (e && Number.isFinite(Number(e.status))) {
        failureReasons.add(`HTTP_${Number(e.status)}`);
      } else {
        failureReasons.add('NETWORK_ERROR');
      }
    } finally {
      completed += 1;
      onProgress(`Inspecting PR diffs & reviews (${completed}/${detailTargets.length})...`);
    }
  });

  const isPartial =
    failedDetailPrs > 0 || skippedDetailPrs > 0 || truncatedPaginationPrs > 0 || rateLimited;
  const reasonsList = [...failureReasons];
  const scanCompleteness = {
    status: isPartial ? 'partial' : 'complete',
    partial: isPartial,
    incomplete: isPartial,
    requested_detail_prs: detailTargets.length,
    fetched_detail_prs: fetchedDetailPrs,
    failed_detail_prs: failedDetailPrs,
    skipped_detail_prs: skippedDetailPrs,
    truncated_pagination_prs: truncatedPaginationPrs,
    rate_limited: rateLimited,
    failure_reasons: reasonsList,
    warning: isPartial
      ? `Partial scan (incomplete): fetched details for ${fetchedDetailPrs}/${detailTargets.length} PRs (${failedDetailPrs} failed, ${skippedDetailPrs} skipped${truncatedPaginationPrs > 0 ? `, ${truncatedPaginationPrs} pagination-truncated` : ''}${reasonsList.length > 0 ? `; reasons: ${reasonsList.join(', ')}` : ''}). Hunk thrash and Zombie-Green metrics may be undercounted.`
      : null,
  };

  const report = analyzePrDataset(repoMeta, prArray, detailsMap, {
    assumptions: options.assumptions,
    sourceMode: 'live_github',
  });
  report.rate_limit = rateLimit;
  report.scan_completeness = scanCompleteness;
  return report;
}
