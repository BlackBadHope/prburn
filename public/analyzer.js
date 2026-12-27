/**
 * PRBurn — Zero-Dependency ESM PR Forensics & CI Burn Engine
 * Works identically in Node.js 22+ and modern browsers (no Node builtins).
 *
 * Measures:
 *   - Coding-agent & AI-attributed PR footprint (excluding dependency/mirror bots)
 *   - Rejected / abandoned AI-PR waste rate
 *   - Explicit revert density
 *   - 48-hour exact hunk-overlap thrashing loops (±5 lines on non-noise files)
 *   - "Zombie-Green" unreviewed merges (0 non-author human approvals)
 *   - Transparent monthly CI + reviewer burn dollar projections
 */

export const ANALYZER_VERSION = '1.0.0';

export const REPO_SLUG_RE = /^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/;

const DEP_OR_MIRROR_BOT_RE = /(^dependabot|^renovate|^copyberry|^copybara|^mergify|^kodiak|^bors|^release-please|^changesets|^greenkeeper|^snyk-bot|^pre-commit-ci|^imgbot|^allcontributors)/i;
const BOT_LOGIN_RE = /(\[bot\]$|-bot$|^copilot|^devin|^claude|^codex|^cursor|^coderabbit|^sweep|^openhands|^github-actions|^allhands|^aider|^factory-droid|^junie|^qodo|^cody-agent|^opencode-agent)/i;
const AI_REF_RE = /(^|\/|-|_)(copilot|devin|claude|codex|cursor|opencode|openhands|autofix|swe-agent|aider|cline|roo|windsurf|agent-fix)(\/|-|_|$)/i;
const AI_BODY_RE = /(co-authored-by:.*(claude|copilot|codex|gemini|cursor|devin|opencode|openhands|anthropic|openai|aider|cline|windsurf)|generated\s+(with|by)\s+(claude|codex|copilot|cursor|devin|opencode|openhands|ai|aider|cline)|🤖\s*generated\s+with|claude\s+code\s+session|made\s+with\s+cursor)/i;
const FIX_TITLE_RE = /\b(fix|hotfix|revert|rollback|ci|lint|flaky|retry|format|typecheck|build|broken|oops|followup|follow-up|patch|regression)\b/i;
const REVERT_RE = /(^revert\b|\brevert\s+["'#]|\brollback\b|\bback\s*out\b)/i;
const NOISE_FILE_RE = /(package-lock\.json$|yarn\.lock$|pnpm-lock\.yaml$|bun\.lockb?$|Cargo\.lock$|poetry\.lock$|uv\.lock$|go\.sum$|composer\.lock$|Gemfile\.lock$|\/i18n\/|\/locales?\/|translation\.json$|\.snap$)/i;

export const DEFAULT_COST_ASSUMPTIONS = Object.freeze({
  ciMinutesPerRun: 14,
  ciRunsPerPr: 2.4,
  ciCostPerMinUsd: 0.016,
  reviewerHourlyUsd: 115,
  reviewerMinutesPerPr: 18,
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

export function normalizeAssumptions(input = {}) {
  const src = input && typeof input === 'object' ? input : {};
  return {
    ciMinutesPerRun: clampNum(src.ciMinutesPerRun, 1, 240, DEFAULT_COST_ASSUMPTIONS.ciMinutesPerRun),
    ciRunsPerPr: clampNum(src.ciRunsPerPr, 0.5, 25, DEFAULT_COST_ASSUMPTIONS.ciRunsPerPr),
    ciCostPerMinUsd: clampNum(src.ciCostPerMinUsd, 0.001, 2.0, DEFAULT_COST_ASSUMPTIONS.ciCostPerMinUsd),
    reviewerHourlyUsd: clampNum(src.reviewerHourlyUsd, 10, 500, DEFAULT_COST_ASSUMPTIONS.reviewerHourlyUsd),
    reviewerMinutesPerPr: clampNum(src.reviewerMinutesPerPr, 1, 180, DEFAULT_COST_ASSUMPTIONS.reviewerMinutesPerPr),
    revertMultiplier: clampNum(src.revertMultiplier, 1, 10, DEFAULT_COST_ASSUMPTIONS.revertMultiplier),
    windowDaysFallback: clampNum(src.windowDaysFallback, 1, 365, DEFAULT_COST_ASSUMPTIONS.windowDaysFallback),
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
 */
export function hunksOverlap(rA, rB, pad = 5) {
  if (!Array.isArray(rA) || !Array.isArray(rB) || rA.length === 0 || rB.length === 0) return false;
  const p = clampNum(pad, 0, 500, 5);
  for (const segA of rA) {
    if (!Array.isArray(segA) || segA.length < 2) continue;
    const [s1, e1] = segA;
    for (const segB of rB) {
      if (!Array.isArray(segB) || segB.length < 2) continue;
      const [s2, e2] = segB;
      if (s1 - p <= e2 && s2 - p <= e1) return true;
    }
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

  if (DEP_OR_MIRROR_BOT_RE.test(login)) {
    return { kind: 'dep_or_mirror_bot', signal: `mirror_dep:${login}` };
  }
  if (userType === 'Bot' || BOT_LOGIN_RE.test(login)) {
    return { kind: 'coding_agent_bot', signal: `login:${login}` };
  }
  if (AI_BODY_RE.test(body)) {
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
  return /^https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(\/[A-Za-z0-9_./#?=&%-]*)?$/.test(url);
}

/**
 * Pure deterministic monthly CI + reviewer burn calculator and composite Slop Index (0-100).
 */
export function computeBurnEstimate(reportMetrics, rawAssumptions = DEFAULT_COST_ASSUMPTIONS) {
  const assumptions = normalizeAssumptions(rawAssumptions);
  const sample = reportMetrics?.sample || {};
  const agent = reportMetrics?.agent_footprint || {};
  const forensics = reportMetrics?.forensics || {};

  const totalPrs = Math.max(0, Number(sample.total_prs_fetched) || 0);
  if (totalPrs === 0) {
    return {
      assumptions,
      sample_window_days: assumptions.windowDaysFallback,
      monthly_scale_factor: 1,
      monthly_prs_projected: 0,
      ci_cost_per_pr_usd: round2(assumptions.ciMinutesPerRun * assumptions.ciRunsPerPr * assumptions.ciCostPerMinUsd),
      reviewer_cost_per_pr_usd: round2((assumptions.reviewerMinutesPerPr / 60) * assumptions.reviewerHourlyUsd),
      wasted_abandoned_ci_usd_mo: 0,
      wasted_abandoned_review_usd_mo: 0,
      revert_thrash_cost_usd_mo: 0,
      total_monthly_burn_usd: 0,
      annual_burn_usd: 0,
      zombie_merges_per_month: 0,
      slop_index: 0,
      grade: 'N/A',
      verdict: 'No pull requests in sample',
      slop_components: { waste: 0, thrash: 0, reverts: 0, zombie: 0 },
    };
  }

  const windowDays = clampNum(sample.sample_window_days, 1, 90, assumptions.windowDaysFallback);
  const scaleFactor = round3(30 / windowDays);
  const monthlyPrsProjected = Math.round(totalPrs * scaleFactor);

  const ciPerPr = assumptions.ciMinutesPerRun * assumptions.ciRunsPerPr * assumptions.ciCostPerMinUsd;
  const reviewPerPr = (assumptions.reviewerMinutesPerPr / 60) * assumptions.reviewerHourlyUsd;

  const closedUnmerged = Math.max(0, Number(sample.closed_unmerged_in_sample) || 0);
  const explicitReverts = Math.max(0, Number(forensics.explicit_reverts) || 0);
  const churnedPrs = Math.max(0, Number(forensics.churned_pr_count) || 0);
  const detailedCount = Math.max(0, Number(sample.detailed_prs_with_diffs) || 0);

  // Scale churned PRs measured in detailed subset proportionally to full sample
  const projectedChurnedInSample =
    detailedCount > 0 ? Math.min(totalPrs, Math.round((churnedPrs / detailedCount) * totalPrs)) : 0;
  const reworkEventsInSample = Math.max(explicitReverts, projectedChurnedInSample);

  // Abandoned PRs consume full CI cycles + ~50% of a normal review pass for triage
  const wastedAbandonedCiMo = closedUnmerged * scaleFactor * ciPerPr;
  const wastedAbandonedReviewMo = closedUnmerged * scaleFactor * (reviewPerPr * 0.5);

  // Reverts & 48h hunk-thrash rework consume revertMultiplier * (CI + full review)
  const revertThrashMo = reworkEventsInSample * scaleFactor * (ciPerPr + reviewPerPr) * assumptions.revertMultiplier;

  const totalMonthlyBurn = Math.max(0, wastedAbandonedCiMo + wastedAbandonedReviewMo + revertThrashMo);
  const annualBurn = totalMonthlyBurn * 12;

  const zombiePct = clampNum(forensics.zombie_green_pct, 0, 100, 0);
  const mergedInSample = Math.max(0, Number(sample.merged_in_sample) || 0);
  const zombieMergesPerMonth = Math.round(mergedInSample * (zombiePct / 100) * scaleFactor);

  // Composite Slop Index (0..100), transparent weighted formula
  const overallAbandon = clampNum(agent.overall_abandon_rate, 0, 1, 0);
  const agentAbandon = clampNum(agent.agent_abandon_rate, 0, 1, 0);
  const effectiveWasteRate = Math.min(1, Math.max(overallAbandon, overallAbandon * 0.65 + agentAbandon * 0.35));

  const alpha = clampNum(forensics.endogenous_churn_alpha, 0, 1, 0);
  const revertDensity = Math.min(1, (explicitReverts / Math.max(1, totalPrs)) * 10);

  const compWaste = round1(effectiveWasteRate * 30);
  const compThrash = round1(Math.min(1, alpha * 2.5) * 25);
  const compReverts = round1(revertDensity * 20);
  const compZombie = round1((zombiePct / 100) * 25);

  const slopIndex = Math.min(100, Math.max(0, Math.round(compWaste + compThrash + compReverts + compZombie)));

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

  return {
    assumptions,
    sample_window_days: round1(windowDays),
    monthly_scale_factor: scaleFactor,
    monthly_prs_projected: monthlyPrsProjected,
    ci_cost_per_pr_usd: round2(ciPerPr),
    reviewer_cost_per_pr_usd: round2(reviewPerPr),
    wasted_abandoned_ci_usd_mo: Math.round(wastedAbandonedCiMo),
    wasted_abandoned_review_usd_mo: Math.round(wastedAbandonedReviewMo),
    revert_thrash_cost_usd_mo: Math.round(revertThrashMo),
    total_monthly_burn_usd: Math.round(totalMonthlyBurn),
    annual_burn_usd: Math.round(annualBurn),
    zombie_merges_per_month: zombieMergesPerMonth,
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
export function analyzePrDataset(repoMeta, prs, prDetailsMap = {}, options = {}) {
  const safeMeta = repoMeta && typeof repoMeta === 'object' ? repoMeta : {};
  const repoFullName = String(safeMeta.full_name || safeMeta.repo || 'local/offline-dataset').trim() || 'local/offline-dataset';
  const safePrs = Array.isArray(prs) ? prs.filter((p) => p && typeof p === 'object') : [];
  const assumptions = normalizeAssumptions(options.assumptions);
  const analyzedAtUtc = typeof options.analyzedAtUtc === 'string' ? options.analyzedAtUtc : new Date().toISOString();
  const sourceMode = String(options.sourceMode || 'offline_json');

  const getDetail = (num) => {
    if (!prDetailsMap) return null;
    if (prDetailsMap instanceof Map) return prDetailsMap.get(num) || prDetailsMap.get(String(num)) || null;
    if (typeof prDetailsMap === 'object') return prDetailsMap[num] || prDetailsMap[String(num)] || null;
    return null;
  };

  const enriched = safePrs.map((pr, index) => {
    const number = Math.max(0, Number(pr.number) || index + 1);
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
    const updatedMs = Date.parse(pr.updated_at || '');
    const tsMs = Number.isFinite(mergedMs)
      ? mergedMs
      : Number.isFinite(createdMs)
        ? createdMs
        : Number.isFinite(updatedMs)
          ? updatedMs
          : 0;

    const detail = getDetail(number) || (Array.isArray(pr.files) ? { files: pr.files, reviews: pr.reviews } : null);
    let files = [];
    let humanApprovals = null;
    let botReviews = null;

    if (detail && Array.isArray(detail.files)) {
      files = detail.files
        .filter((f) => f && typeof f.filename === 'string' && !isNoiseFile(f.filename))
        .map((f) => ({
          filename: f.filename,
          additions: Math.max(0, Number(f.additions) || 0),
          deletions: Math.max(0, Number(f.deletions) || 0),
          hunks: Array.isArray(f.hunks) ? f.hunks : parseHunkRanges(f.patch),
        }));
    }

    if (detail && Array.isArray(detail.reviews)) {
      const humanApprovers = new Set();
      const botReviewers = new Set();
      const authorLogin = String(pr.user?.login || pr.author || 'unknown');
      for (const r of detail.reviews) {
        if (!r || typeof r !== 'object') continue;
        const login = String(r.user?.login || r.author || '');
        if (!login) continue;
        const isBot = r.user?.type === 'Bot' || BOT_LOGIN_RE.test(login);
        if (isBot) botReviewers.add(login);
        else if (String(r.state || '').toUpperCase() === 'APPROVED' && login !== authorLogin) {
          humanApprovers.add(login);
        }
      }
      humanApprovals = humanApprovers.size;
      botReviews = botReviewers.size;
    } else if (typeof pr.human_approvals === 'number') {
      humanApprovals = Math.max(0, pr.human_approvals);
      botReviews = Math.max(0, Number(pr.bot_reviews) || 0);
    }

    const title = String(pr.title || `(PR #${number})`).slice(0, 220);

    return {
      number,
      title,
      url: safeUrl,
      author: String(pr.user?.login || pr.author || 'unknown'),
      author_type: String(pr.user?.type || pr.author_type || 'User'),
      agent_class: auth.kind,
      agent_signal: auth.signal,
      branch: String(pr.head?.ref || pr.branch || ''),
      state,
      merged,
      closed_unmerged: closedUnmerged,
      created_at: pr.created_at || null,
      merged_at: pr.merged_at || null,
      updated_at: pr.updated_at || null,
      ts_ms: tsMs,
      is_revert: REVERT_RE.test(title),
      is_fix_like: FIX_TITLE_RE.test(title),
      files,
      human_approvals: humanApprovals,
      bot_reviews: botReviews,
    };
  });

  // Compute observed sample window in days across valid timestamps
  const validTimes = enriched
    .map((p) => Date.parse(p.updated_at || p.created_at || ''))
    .filter((t) => Number.isFinite(t))
    .sort((a, b) => a - b);

  let sampleWindowDays = assumptions.windowDaysFallback;
  if (validTimes.length >= 2) {
    const spanDays = (validTimes[validTimes.length - 1] - validTimes[0]) / (24 * 3600 * 1000);
    sampleWindowDays = clampNum(spanDays, 1, 90, assumptions.windowDaysFallback);
  }

  // Chronological detailed PRs for 48h hunk-overlap thrashing analysis
  const detailed = enriched.filter((p) => p.files.length > 0).sort((a, b) => a.ts_ms - b.ts_ms);
  const WINDOW_MS = 48 * 3600 * 1000;

  const hunkOscillations = [];
  const fileTouchCounts = new Map();
  const churnedPrNums = new Set();

  for (const pr of detailed) {
    for (const f of pr.files) {
      fileTouchCounts.set(f.filename, (fileTouchCounts.get(f.filename) || 0) + 1);
    }
  }

  for (let i = 0; i < detailed.length; i++) {
    const a = detailed[i];
    const mapA = new Map(a.files.map((f) => [f.filename, f.hunks]));
    for (let j = i + 1; j < detailed.length; j++) {
      const b = detailed[j];
      const dtMs = b.ts_ms - a.ts_ms;
      if (dtMs < 0) continue;
      if (dtMs > WINDOW_MS) break;

      const overlapFiles = [];
      let hunkHit = false;
      for (const fb of b.files) {
        if (mapA.has(fb.filename)) {
          const hit = hunksOverlap(mapA.get(fb.filename), fb.hunks, 5);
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

  const totalPrs = enriched.length;
  const mergedPrs = enriched.filter((p) => p.merged);
  const closedUnmergedPrs = enriched.filter((p) => p.closed_unmerged);
  const openPrs = enriched.filter((p) => p.state === 'open');
  const agentPrs = enriched.filter((p) => isCodingAgentClass(p.agent_class));
  const depMirrorPrs = enriched.filter((p) => p.agent_class === 'dep_or_mirror_bot');
  const agentMerged = agentPrs.filter((p) => p.merged);
  const agentAbandoned = agentPrs.filter((p) => p.closed_unmerged);
  const reverts = enriched.filter((p) => p.is_revert);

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

  const detailedMerged = detailed.filter(
    (p) => p.merged && p.human_approvals !== null && p.agent_class !== 'dep_or_mirror_bot'
  );
  const zombieGreenMerged = detailedMerged.filter((p) => p.human_approvals === 0);
  const agentDetailedMerged = detailedMerged.filter((p) => isCodingAgentClass(p.agent_class));
  const agentZombieGreen = agentDetailedMerged.filter((p) => p.human_approvals === 0);

  const alphaEndogenous = detailed.length > 0 ? round3(churnedPrNums.size / detailed.length) : 0;
  const decidedAll = mergedPrs.length + closedUnmergedPrs.length;
  const wasteRateAll = decidedAll > 0 ? round3(closedUnmergedPrs.length / decidedAll) : 0;
  const decidedAgent = agentMerged.length + agentAbandoned.length;
  const wasteRateAgent = decidedAgent > 0 ? round3(agentAbandoned.length / decidedAgent) : 0;

  const grossMerged = detailedMerged.length;
  const revertOrChurnedMerged = detailedMerged.filter((p) => p.is_revert || churnedPrNums.has(p.number)).length;
  const netEffectiveMerged = Math.max(0, grossMerged - revertOrChurnedMerged);
  const netRatio = grossMerged > 0 ? round3(netEffectiveMerged / grossMerged) : 1;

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
    stars: Math.max(0, Number(safeMeta.stargazers_count ?? safeMeta.stars) || 0),
    html_url: repoHtmlUrl,
    description: String(safeMeta.description || '').slice(0, 220),
    default_branch: String(safeMeta.default_branch || 'main'),
    analyzed_at_utc: analyzedAtUtc,
    source_mode: sourceMode,
    sample: {
      total_prs_fetched: totalPrs,
      detailed_prs_with_diffs: detailed.length,
      merged_in_sample: mergedPrs.length,
      closed_unmerged_in_sample: closedUnmergedPrs.length,
      open_in_sample: openPrs.length,
      sample_window_days: round1(sampleWindowDays),
    },
    agent_footprint: {
      agent_or_bot_prs: agentPrs.length,
      agent_share_pct: totalPrs > 0 ? round1((agentPrs.length / totalPrs) * 100) : 0,
      coding_agent_bot_prs: enriched.filter((p) => p.agent_class === 'coding_agent_bot').length,
      ai_attributed_prs: enriched.filter((p) => p.agent_class === 'ai_agent_signal').length,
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
      endogenous_churn_alpha: alphaEndogenous,
      zombie_green_unreviewed_merged: zombieGreenMerged.length,
      zombie_green_sample_size: detailedMerged.length,
      zombie_green_pct: detailedMerged.length > 0 ? round1((zombieGreenMerged.length / detailedMerged.length) * 100) : 0,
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

/**
 * Normalizes various offline JSON formats into a PRBurn report without any network calls.
 */
export function parseOfflinePayload(rawInput, assumptions = DEFAULT_COST_ASSUMPTIONS) {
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

  // Case 1: Already a PRBurn report object
  if (typeof parsed.repo === 'string' && parsed.sample && parsed.forensics && parsed.agent_footprint) {
    return {
      ...parsed,
      source_mode: 'offline_json',
      burn: computeBurnEstimate(parsed, assumptions),
    };
  }

  // Case 2: PRBurn benchmarks bundle -> analyze first repo
  if (Array.isArray(parsed.repos) && parsed.repos.length > 0 && parsed.repos[0]?.forensics) {
    const first = parsed.repos[0];
    return {
      ...first,
      source_mode: 'offline_json',
      burn: computeBurnEstimate(first, assumptions),
    };
  }

  // Case 3: Raw array of GitHub PR objects
  if (Array.isArray(parsed)) {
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
      throw new Error(`Repository "${check.slug}" not found or private. Check the owner/repo spelling or supply a read-only token in memory.`);
    }
    if (res.status === 401) {
      throw new Error('GitHub rejected the token (401 Unauthorized). Clear the token or use a valid read-only PAT.');
    }
    if (res.status === 403 || res.status === 429) {
      const resetNote = rateLimit.resetUtc ? ` Resets at ${rateLimit.resetUtc.slice(11, 19)} UTC.` : '';
      const err = new Error(
        `GitHub API rate limit reached (${res.status}).${resetNote} Add a temporary read-only GitHub token in memory (5,000 req/hr) or use the Offline JSON Analyzer below.`
      );
      err.code = 'RATE_LIMIT';
      err.rateLimit = { ...rateLimit };
      throw err;
    }
    if (!res.ok) {
      throw new Error(`GitHub API returned HTTP ${res.status} for ${pathSuffix}.`);
    }
    return res.json();
  }

  onProgress(`Fetching repository metadata for ${check.slug}...`);
  const repoMeta = await ghGet(`repos/${check.owner}/${check.repo}`);

  onProgress(`Fetching latest ${prLimit} pull requests...`);
  const prs = await ghGet(
    `repos/${check.owner}/${check.repo}/pulls?state=all&sort=updated&direction=desc&per_page=${prLimit}`
  );

  const prArray = Array.isArray(prs) ? prs : [];
  // Prioritize AI/bot PRs, reverts, and merged PRs for diff + review inspection
  const prioritized = [
    ...prArray.filter((p) => {
      const cls = classifyAuthor(p, check.slug).kind;
      return cls !== 'human_or_untagged' || REVERT_RE.test(p.title || '');
    }),
    ...prArray.filter((p) => {
      const cls = classifyAuthor(p, check.slug).kind;
      return cls === 'human_or_untagged' && !REVERT_RE.test(p.title || '') && Boolean(p.merged_at);
    }),
    ...prArray.filter((p) => {
      const cls = classifyAuthor(p, check.slug).kind;
      return cls === 'human_or_untagged' && !REVERT_RE.test(p.title || '') && !p.merged_at;
    }),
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

  const detailsMap = {};
  let completed = 0;

  await runWithPool(detailTargets, 4, async (pr) => {
    // Stop early if rate limit is nearly exhausted so the scan still succeeds with partial detail
    if (rateLimit.remaining !== null && rateLimit.remaining <= 2) return;
    try {
      const [files, reviews] = await Promise.all([
        ghGet(`repos/${check.owner}/${check.repo}/pulls/${pr.number}/files?per_page=100`),
        ghGet(`repos/${check.owner}/${check.repo}/pulls/${pr.number}/reviews?per_page=50`),
      ]);
      detailsMap[pr.number] = {
        files: Array.isArray(files) ? files : [],
        reviews: Array.isArray(reviews) ? reviews : [],
      };
    } catch (e) {
      if (e && e.code === 'RATE_LIMIT') {
        return;
      }
    } finally {
      completed += 1;
      onProgress(`Inspecting PR diffs & reviews (${completed}/${detailTargets.length})...`);
    }
  });

  const report = analyzePrDataset(repoMeta, prArray, detailsMap, {
    assumptions: options.assumptions,
    sourceMode: 'live_github',
  });
  report.rate_limit = rateLimit;
  return report;
}
