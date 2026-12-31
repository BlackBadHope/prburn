import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_COST_ASSUMPTIONS,
  MAX_OFFLINE_PRS,
  MIN_EXTRAPOLATION_WINDOW_DAYS,
  analyzePrDataset,
  classifyAuthor,
  computeBurnEstimate,
  countNetHumanApprovals,
  fetchGitHubRepoForensics,
  hunksOverlap,
  isNoiseFile,
  parseDeepLinkRepo,
  parseHunkRanges,
  parseOfflinePayload,
  validateRepoSlug,
} from '../public/analyzer.js';

test('validateRepoSlug accepts owner/repo and full GitHub URLs while rejecting traversal/injection', () => {
  assert.deepEqual(validateRepoSlug('openclaw/openclaw'), {
    valid: true,
    slug: 'openclaw/openclaw',
    owner: 'openclaw',
    repo: 'openclaw',
    error: null,
  });

  const fromUrl = validateRepoSlug('  https://github.com/openai/codex.git  ');
  assert.equal(fromUrl.valid, true);
  assert.equal(fromUrl.slug, 'openai/codex');

  for (const bad of [
    '',
    'just-one-segment',
    '../etc/passwd',
    'owner/..',
    'owner/repo?foo=bar',
    'https://evil.example.com/a/b',
    'owner/<script>',
    'a'.repeat(105) + '/repo',
  ]) {
    assert.equal(validateRepoSlug(bad).valid, false, `Expected invalid for: ${bad}`);
  }
});

test('parseDeepLinkRepo accepts strictly valid ?repo=owner/repo and rejects XSS, traversal, URLs, padding, duplicates, and oversized queries', () => {
  assert.equal(parseDeepLinkRepo('?repo=cline/cline'), 'cline/cline');
  assert.equal(parseDeepLinkRepo('?foo=1&repo=anomalyco/opencode&bar=2'), 'anomalyco/opencode');
  assert.equal(parseDeepLinkRepo('?repo=OpenHands%2FOpenHands'), 'OpenHands/OpenHands');
  assert.equal(parseDeepLinkRepo('repo=a.b_c-1/d.e_f-2'), 'a.b_c-1/d.e_f-2');

  const hostileQueries = [
    '',
    '?',
    '?other=cline/cline',
    '?repo=',
    '?repo=just-one-segment',
    // Path traversal & dot segments
    '?repo=../etc/passwd',
    '?repo=owner/..',
    '?repo=./repo',
    '?repo=owner/.',
    '?repo=owner/a..b',
    '?repo=..%2F..%2Fetc%2Fpasswd',
    // XSS payloads
    '?repo=owner/%3Cscript%3Ealert(1)%3C/script%3E',
    '?repo=a/b%22onload=%22alert(1)',
    '?repo=javascript:alert(1)',
    '?repo=owner/repo%0Ainject',
    // Full URLs / SSRF (must require strict owner/repo slug only)
    '?repo=https://github.com/cline/cline',
    '?repo=http://169.254.169.254/latest/meta-data',
    // Whitespace smuggling
    '?repo=%20cline/cline',
    '?repo=cline/cline%20',
    // Parameter pollution (duplicate repo params)
    '?repo=cline/cline&repo=evil/repo',
    // Oversized segment (>100 chars) and oversized query (>2048 chars)
    `?repo=${'a'.repeat(101)}/repo`,
    `?repo=cline/cline&pad=${'x'.repeat(2100)}`,
  ];

  for (const q of hostileQueries) {
    assert.equal(parseDeepLinkRepo(q), null, `Expected null for hostile query: ${q.slice(0, 80)}`);
  }
  assert.equal(parseDeepLinkRepo(null), null);
  assert.equal(parseDeepLinkRepo(undefined), null);
});

test('classifyAuthor separates dep/mirror bots, coding-agent bots, AI body/branch signals, and avoids repo self-match false positives', () => {
  assert.equal(classifyAuthor({ user: { login: 'dependabot[bot]', type: 'Bot' } }).kind, 'dep_or_mirror_bot');
  assert.equal(classifyAuthor({ user: { login: 'renovate[bot]', type: 'Bot' } }).kind, 'dep_or_mirror_bot');
  assert.equal(classifyAuthor({ user: { login: 'copyberry[bot]', type: 'Bot' } }).kind, 'dep_or_mirror_bot');
  assert.equal(classifyAuthor({ user: { login: 'mergify[bot]', type: 'Bot' } }).kind, 'dep_or_mirror_bot');
  assert.equal(classifyAuthor({ user: { login: 'snyk-bot', type: 'User' } }).kind, 'dep_or_mirror_bot');

  // Prefix spoofing must NEVER classify as dep_or_mirror_bot
  assert.equal(classifyAuthor({ user: { login: 'dependabot-dev', type: 'User' } }).kind, 'human_or_untagged');
  assert.equal(classifyAuthor({ user: { login: 'renovate-helper', type: 'User' } }).kind, 'human_or_untagged');
  assert.equal(classifyAuthor({ user: { login: 'mergify-user', type: 'User' } }).kind, 'human_or_untagged');
  assert.equal(classifyAuthor({ user: { login: 'kodiak', type: 'User' } }).kind, 'human_or_untagged');
  assert.equal(classifyAuthor({ user: { login: 'bors-bot', type: 'User' } }).kind, 'coding_agent_bot');

  assert.equal(classifyAuthor({ user: { login: 'devin-ai-integration[bot]', type: 'Bot' } }).kind, 'coding_agent_bot');
  assert.equal(classifyAuthor({ user: { login: 'codex-bot', type: 'User' } }).kind, 'coding_agent_bot');

  assert.equal(
    classifyAuthor({
      user: { login: 'alice', type: 'User' },
      body: 'Refactored queue.\nCo-Authored-By: Claude <claude-bot@example.com>',
    }).kind,
    'ai_agent_signal'
  );

  // Branch containing "codex" in a non-codex repo => AI signal
  assert.equal(
    classifyAuthor({ user: { login: 'alice', type: 'User' }, head: { ref: 'codex/fix-auth' } }, 'acme/webapp').kind,
    'ai_agent_signal'
  );

  // Branch containing "codex" INSIDE openai/codex repo => NOT a false positive
  assert.equal(
    classifyAuthor({ user: { login: 'alice', type: 'User' }, head: { ref: 'codex/fix-cli' } }, 'openai/codex').kind,
    'human_or_untagged'
  );

  assert.equal(classifyAuthor({ user: { login: 'bob', type: 'User' }, head: { ref: 'feat/parser' }, body: 'Handwritten' }).kind, 'human_or_untagged');
});

test('parseHunkRanges and hunksOverlap accurately detect overlapping hunks within pad tolerance', () => {
  const patchA = '@@ -10,5 +10,12 @@ function a()\n+line\n@@ -80,4 +85,6 @@ function b()';
  const patchB = '@@ -20,3 +24,5 @@ function a()';
  const patchFar = '@@ -200,2 +210,3 @@ function z()';

  const rA = parseHunkRanges(patchA);
  const rB = parseHunkRanges(patchB);
  const rFar = parseHunkRanges(patchFar);

  assert.deepEqual(rA, [
    [10, 22],
    [85, 91],
  ]);
  assert.equal(hunksOverlap(rA, rB, 5), true); // 22 and 24 are within ±5 lines
  assert.equal(hunksOverlap(rA, rB, 1), false); // outside ±1 line
  assert.equal(hunksOverlap(rA, rFar, 5), false);
  // Two-pointer sweep correctness on unsorted/nested intervals + O(|A|+|B|) perf sanity
  assert.equal(hunksOverlap([[50, 60], [1, 100]], [[20, 25]], 0), true);
  assert.equal(hunksOverlap([[100, 120], [1, 10]], [[40, 50]], 5), false);
  const bigA = Array.from({ length: 200 }, (_, i) => [i * 20, i * 20 + 2]);
  const bigB = Array.from({ length: 200 }, (_, i) => [i * 20 + 10, i * 20 + 12]);
  assert.equal(hunksOverlap(bigA, bigB, 5), false);
  assert.equal(isNoiseFile('package-lock.json'), true);
  assert.equal(isNoiseFile('src/engine/router.ts'), false);
});

test('analyzePrDataset accurately detects reverts, 48h hunk-overlap thrash, Zombie-Green merges, and excludes dep bots + lockfiles', () => {
  const prs = [
    {
      number: 10,
      title: 'feat: add agent scheduler',
      state: 'closed',
      merged_at: '2026-12-20T10:00:00Z',
      created_at: '2026-12-20T08:00:00Z',
      updated_at: '2026-12-20T10:00:00Z',
      user: { login: 'claude-bot', type: 'Bot' },
      head: { ref: 'claude/scheduler' },
      html_url: 'https://github.com/acme/demo/pull/10',
    },
    {
      number: 11,
      title: 'fix: scheduler deadlock hotfix',
      state: 'closed',
      merged_at: '2026-12-20T18:00:00Z',
      created_at: '2026-12-20T17:00:00Z',
      updated_at: '2026-12-20T18:00:00Z',
      user: { login: 'claude-bot', type: 'Bot' },
      head: { ref: 'claude/hotfix' },
      html_url: 'https://github.com/acme/demo/pull/11',
    },
    {
      number: 12,
      title: 'Revert "feat: add agent scheduler"',
      state: 'closed',
      merged_at: '2026-12-21T02:00:00Z',
      created_at: '2026-12-21T01:00:00Z',
      updated_at: '2026-12-21T02:00:00Z',
      user: { login: 'maintainer', type: 'User' },
      head: { ref: 'revert-10' },
      html_url: 'https://github.com/acme/demo/pull/12',
    },
    {
      number: 13,
      title: 'chore: speculative AI cleanup',
      state: 'closed',
      merged_at: null,
      created_at: '2026-12-22T01:00:00Z',
      updated_at: '2026-12-22T03:00:00Z',
      user: { login: 'devin[bot]', type: 'Bot' },
      head: { ref: 'devin/cleanup' },
      html_url: 'https://github.com/acme/demo/pull/13',
    },
    {
      number: 14,
      title: 'chore(deps): bump lodash',
      state: 'closed',
      merged_at: '2026-12-23T01:00:00Z',
      created_at: '2026-12-23T00:00:00Z',
      updated_at: '2026-12-23T01:00:00Z',
      user: { login: 'dependabot[bot]', type: 'Bot' },
      head: { ref: 'dependabot/lodash' },
      html_url: 'https://github.com/acme/demo/pull/14',
    },
  ];

  const details = {
    10: {
      files: [
        { filename: 'src/scheduler.js', additions: 40, deletions: 5, patch: '@@ -10,5 +10,30 @@' },
        { filename: 'package-lock.json', additions: 500, deletions: 200, patch: '@@ -1,5 +1,500 @@' },
      ],
      reviews: [], // Zombie-Green!
    },
    11: {
      files: [{ filename: 'src/scheduler.js', additions: 8, deletions: 4, patch: '@@ -15,4 +15,10 @@' }],
      reviews: [{ user: { login: 'coderabbitai[bot]', type: 'Bot' }, state: 'APPROVED' }], // Bot review != human approval => Zombie-Green!
    },
    12: {
      files: [{ filename: 'src/scheduler.js', additions: 5, deletions: 40, patch: '@@ -10,30 +10,5 @@' }],
      reviews: [{ user: { login: 'reviewer2', type: 'User' }, state: 'APPROVED' }], // Real human approval
    },
    14: {
      files: [{ filename: 'package.json', additions: 1, deletions: 1, patch: '@@ -5,1 +5,1 @@' }],
      reviews: [],
    },
  };

  const report = analyzePrDataset({ full_name: 'acme/demo', stargazers_count: 500 }, prs, details, {
    sourceMode: 'benchmark',
  });

  assert.equal(report.sample.total_prs_fetched, 5);
  assert.equal(report.sample.non_mirror_prs, 4); // dependabot #14 excluded from active sample!
  assert.equal(report.sample.excluded_dep_mirror_prs, 1);
  assert.equal(report.agent_footprint.agent_or_bot_prs, 3); // #10, #11, #13 (dependabot #14 excluded!)
  assert.equal(report.agent_footprint.dep_or_mirror_bot_prs, 1);
  assert.equal(report.agent_footprint.agent_closed_unmerged, 1);
  assert.equal(report.forensics.explicit_reverts, 1);
  assert.equal(report.forensics.revert_prs[0].number, 12);
  assert.ok(report.forensics.exact_hunk_overlap_pairs_48h >= 2);
  // Zombie-Green excludes dep_or_mirror_bot (#14), checks #10 (0), #11 (0), #12 (1) => 2/3 = 66.7%
  assert.equal(report.forensics.zombie_green_unreviewed_merged, 2);
  assert.equal(report.forensics.zombie_green_sample_size, 3);
  assert.equal(report.forensics.zombie_green_pct, 66.7);
  // package-lock.json must be excluded from hotspots
  assert.equal(
    report.thrashing_file_hotspots.some((h) => h.file === 'package-lock.json'),
    false
  );
  assert.ok(report.burn.slop_index > 40);
  assert.ok(report.burn.observed_sample_burn_usd > 0);
  assert.ok(report.burn.total_monthly_burn_usd > 0);
  // Short 2-day window must be capped at 7-day floor (<= 4.286x)
  assert.equal(report.burn.window_capped, true);
  assert.ok(report.burn.monthly_scale_factor <= 30 / MIN_EXTRAPOLATION_WINDOW_DAYS + 0.01);
});

test('edge cases: 0 PRs, malformed PRs, and negative cost assumptions stay finite and non-negative', () => {
  const empty = analyzePrDataset({ full_name: 'acme/empty', stargazers_count: -10 }, [], {});
  assert.equal(empty.stars, 0);
  assert.equal(empty.burn.slop_index, null);
  assert.equal(empty.burn.total_monthly_burn_usd, 0);
  assert.equal(empty.burn.grade, 'N/A');
  assert.equal(empty.forensics.zombie_green_pct, null);

  const malformed = analyzePrDataset(null, [null, {}, { number: -5, title: null, state: 'closed' }], null);
  assert.equal(malformed.sample.total_prs_fetched, 2);
  assert.ok(Number.isFinite(malformed.burn.total_monthly_burn_usd));
  assert.ok(malformed.burn.total_monthly_burn_usd >= 0);

  const clamped = computeBurnEstimate(malformed, {
    ciCostPerMinUsd: -999,
    ciMinutesPerRun: NaN,
    reviewerHourlyUsd: -50,
  });
  assert.ok(clamped.assumptions.ciCostPerMinUsd > 0);
  assert.equal(clamped.assumptions.ciMinutesPerRun, DEFAULT_COST_ASSUMPTIONS.ciMinutesPerRun);
  assert.ok(clamped.total_monthly_burn_usd >= 0);
});

test('parseOfflinePayload supports raw PR arrays, structured bundles, and rejects malformed JSON', () => {
  const rawArr = JSON.stringify([
    {
      number: 1,
      title: 'Revert "broken deploy"',
      state: 'closed',
      merged_at: '2026-12-25T10:00:00Z',
      created_at: '2026-12-25T09:00:00Z',
      user: { login: 'dev', type: 'User' },
      base: { repo: { full_name: 'org/service', stargazers_count: 42 } },
    },
  ]);
  const rep = parseOfflinePayload(rawArr);
  assert.equal(rep.repo, 'org/service');
  assert.equal(rep.source_mode, 'offline_json');
  assert.equal(rep.forensics.explicit_reverts, 1);

  assert.throws(() => parseOfflinePayload(''), /Empty JSON/);
  assert.throws(() => parseOfflinePayload('{"foo": 123}'), /Unrecognized JSON schema/);
});

test('fetchGitHubRepoForensics handles HTTP 403 rate limits cleanly with reset guidance', async () => {
  const fakeFetch = async () =>
    new Response(JSON.stringify({ message: 'API rate limit exceeded' }), {
      status: 403,
      headers: {
        'x-ratelimit-remaining': '0',
        'x-ratelimit-limit': '60',
        'x-ratelimit-reset': String(Math.floor(Date.now() / 1000) + 1800),
      },
    });

  await assert.rejects(
    () => fetchGitHubRepoForensics('openai/codex', { fetchImpl: fakeFetch }),
    (err) => err.code === 'RATE_LIMIT' && /rate limit reached/i.test(err.message)
  );
});

test('math hardening: sub-day window capped at 7d floor, zero biased subsample extrapolation, slow >90d window scales down honestly', () => {
  // 100 PRs all created within 12 hours (0.5d), only 25 detailed, 4 churned merged PRs
  const baseMs = Date.parse('2026-12-26T00:00:00Z');
  const prs = Array.from({ length: 100 }, (_, i) => ({
    number: i + 1,
    title: i % 10 === 0 ? 'fix: hotfix burst' : 'feat: update',
    state: 'closed',
    merged_at: i < 80 ? new Date(baseMs + i * 360_000).toISOString() : null,
    created_at: new Date(baseMs + i * 360_000).toISOString(),
    updated_at: new Date(baseMs + i * 360_000).toISOString(),
    user: { login: i < 20 ? 'claude-bot' : 'dev', type: i < 20 ? 'Bot' : 'User' },
  }));
  const details = {};
  for (let i = 1; i <= 25; i++) {
    details[i] = {
      files: [{ filename: 'src/core.js', patch: '@@ -10,5 +10,12 @@' }],
      reviews: [],
    };
  }
  const rep = analyzePrDataset({ full_name: 'acme/burst' }, prs, details);
  assert.equal(rep.burn.window_capped, true);
  assert.ok(rep.burn.monthly_scale_factor <= 4.29, `Expected <=4.29x scale, got ${rep.burn.monthly_scale_factor}`);
  assert.ok(rep.burn.observed_rework_prs <= 25, 'Must never extrapolate detailed subset uniformly to 100');
  assert.equal(rep.burn.observed_rework_prs, rep.forensics.churned_pr_count);

  // Slow 180-day window must scale DOWN to 30/180 = 0.167x (not clamped at 90d!)
  const slowPrs = [
    { number: 1, title: 'feat: a', state: 'closed', merged_at: null, created_at: '2026-06-01T00:00:00Z', user: { login: 'u1' } },
    { number: 2, title: 'feat: b', state: 'closed', merged_at: null, created_at: '2026-11-28T00:00:00Z', user: { login: 'u2' } },
  ];
  const slowRep = analyzePrDataset({ full_name: 'acme/slow' }, slowPrs, {});
  assert.equal(slowRep.burn.window_capped, false);
  assert.ok(slowRep.sample.raw_window_days >= 179, `Expected ~180d, got ${slowRep.sample.raw_window_days}`);
  assert.ok(slowRep.burn.monthly_scale_factor < 0.2, `Expected <0.2x scale, got ${slowRep.burn.monthly_scale_factor}`);
});

test('math hardening: mirror bots excluded from hunk thrash & burn, unmerged PRs excluded from 48h hunk thrash, latest review state supersedes stale approval', () => {
  // Latest review state: Alice approves, then requests changes => 0 net approvals (Zombie-Green!)
  const revCounts = countNetHumanApprovals(
    [
      { user: { login: 'alice', type: 'User' }, state: 'APPROVED', submitted_at: '2026-12-20T10:00:00Z' },
      { user: { login: 'alice', type: 'User' }, state: 'CHANGES_REQUESTED', submitted_at: '2026-12-20T11:00:00Z' },
      { user: { login: 'alice', type: 'User' }, state: 'COMMENTED', submitted_at: '2026-12-20T12:00:00Z' },
    ],
    'author1'
  );
  assert.equal(revCounts.humanApprovals, 0);

  // Copybara-only repo => Grade N/A, 0 hunk oscillations, 0 burn, zombie_green_pct === null
  const mirrorPrs = [
    { number: 1, title: 'feat: sync', state: 'closed', merged_at: '2026-12-20T10:00:00Z', created_at: '2026-12-20T09:00:00Z', user: { login: 'copybara-service[bot]', type: 'Bot' } },
    { number: 2, title: 'fix: sync', state: 'closed', merged_at: '2026-12-20T12:00:00Z', created_at: '2026-12-20T11:00:00Z', user: { login: 'copybara-service[bot]', type: 'Bot' } },
  ];
  const mirrorDet = {
    1: { files: [{ filename: 'src/a.rs', patch: '@@ -1,5 +1,10 @@' }], reviews: [] },
    2: { files: [{ filename: 'src/a.rs', patch: '@@ -2,5 +2,10 @@' }], reviews: [] },
  };
  const mirrorRep = analyzePrDataset({ full_name: 'openai/codex' }, mirrorPrs, mirrorDet);
  assert.equal(mirrorRep.sample.mirror_heavy_sample, true);
  assert.equal(mirrorRep.sample.non_mirror_prs, 0);
  assert.equal(mirrorRep.forensics.exact_hunk_overlap_pairs_48h, 0);
  assert.equal(mirrorRep.forensics.zombie_green_pct, null);
  assert.equal(mirrorRep.burn.slop_index, null);
  assert.equal(mirrorRep.burn.total_monthly_burn_usd, 0);

  // Two closed-unmerged PRs touching same hunk within 48h must NOT count as merged hunk thrash
  const unmergedPrs = [
    { number: 10, title: 'feat: draft 1', state: 'closed', merged_at: null, created_at: '2026-12-20T10:00:00Z', user: { login: 'dev1' } },
    { number: 11, title: 'fix: draft 2', state: 'closed', merged_at: null, created_at: '2026-12-20T12:00:00Z', user: { login: 'dev2' } },
  ];
  const unmergedDet = {
    10: { files: [{ filename: 'src/x.js', patch: '@@ -1,5 +1,10 @@' }], reviews: [] },
    11: { files: [{ filename: 'src/x.js', patch: '@@ -1,5 +1,10 @@' }], reviews: [] },
  };
  const unmergedRep = analyzePrDataset({ full_name: 'acme/unmerged' }, unmergedPrs, unmergedDet);
  assert.equal(unmergedRep.forensics.exact_hunk_overlap_pairs_48h, 0);
  assert.equal(unmergedRep.forensics.zombie_green_pct, null);
});

test('security hardening: parseOfflinePayload Case 1 strictly sanitizes hostile pre-built reports', () => {
  const hostile = JSON.stringify({
    repo: 'evil/repo](javascript:alert(1))\nfoo',
    html_url: 'javascript:alert(1)',
    __proto__: { polluted: true },
    sample: { total_prs_fetched: 10, closed_unmerged_in_sample: 2, sample_window_days: 10 },
    agent_footprint: { agent_or_bot_prs: 2, agent_share_pct: 20, agent_abandon_rate: 0.2, overall_abandon_rate: 0.2 },
    forensics: {
      explicit_reverts: 1,
      revert_prs: [{ number: 1, title: 'Revert [click](javascript:alert(1))', author: 'bob', url: 'https://github.com/a/b)[x](javascript:alert(1))' }],
      exact_hunk_overlap_pairs_48h: 0,
      churned_pr_count: 0,
      zombie_green_sample_size: 0,
      zombie_green_pct: 0,
    },
  });
  const rep = parseOfflinePayload(hostile);
  assert.equal(rep.html_url, '');
  assert.equal(rep.forensics.revert_prs[0].url, '');
  assert.equal(rep.forensics.zombie_green_pct, null);
  assert.equal(({}).polluted, undefined);
});

test('math hardening: small-n Zombie-Green confidence damping (n<10) and n=0 weight renormalization', () => {
  const base = {
    sample: { total_prs_fetched: 50, non_mirror_prs: 50, excluded_dep_mirror_prs: 0, closed_unmerged_in_sample: 25, merged_in_sample: 25, raw_window_days: 30 },
    agent_footprint: { agent_or_bot_prs: 10, agent_closed_unmerged: 5, overall_abandon_rate: 0.5, agent_abandon_rate: 0.5 },
  };
  // n=2 merged diffs at 100% zombie => confidence 0.2 => compZombie = 5.0 (not 25.0!)
  const lowN = computeBurnEstimate({
    ...base,
    forensics: { explicit_reverts: 0, churned_pr_count: 0, observed_rework_prs: 0, endogenous_churn_alpha: 0, zombie_green_sample_size: 2, zombie_green_pct: 100 },
  });
  assert.equal(lowN.zombie_low_sample, true);
  assert.equal(lowN.zombie_confidence_factor, 0.2);
  assert.equal(lowN.slop_components.zombie, 5);
  assert.equal(lowN.slop_renormalized_without_zombie, false);

  // n=0 merged diffs => zombie unmeasured => remaining 75 points renormalized to 0..100 (15/75 * 100 = 20)
  const zeroN = computeBurnEstimate({
    ...base,
    forensics: { explicit_reverts: 0, churned_pr_count: 0, observed_rework_prs: 0, endogenous_churn_alpha: 0, zombie_green_sample_size: 0, zombie_green_pct: null },
  });
  assert.equal(zeroN.zombie_unmeasured, true);
  assert.equal(zeroN.slop_renormalized_without_zombie, true);
  assert.equal(zeroN.slop_components.zombie, null);
  assert.equal(zeroN.slop_index, 20);
});

test('DoS & date hardening: parseOfflinePayload caps >2000 PRs and normalizes analyzed_at_utc strictly to ISO-8601', () => {
  const huge = Array.from({ length: MAX_OFFLINE_PRS + 5 }, (_, i) => ({ number: i + 1, title: 'x', state: 'closed' }));
  assert.throws(() => parseOfflinePayload(huge), /safety limit/);

  const nonIso = parseOfflinePayload({
    repo: 'acme/date-test',
    analyzed_at_utc: '2026-12-27 foo bar <script>',
    sample: { total_prs_fetched: 5, non_mirror_prs: 5, closed_unmerged_in_sample: 1, raw_window_days: 10 },
    agent_footprint: { agent_or_bot_prs: 1, agent_share_pct: 20, agent_abandon_rate: 0.2, overall_abandon_rate: 0.2 },
    forensics: { explicit_reverts: 0, churned_pr_count: 0, zombie_green_sample_size: 0, zombie_green_pct: null },
  });
  assert.match(nonIso.analyzed_at_utc, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
  assert.equal(nonIso.analyzed_at_utc.includes('foo'), false);

  for (const badWin of [null, '', 0, -5, undefined]) {
    const fallbackWin = parseOfflinePayload({
      repo: 'acme/win-fallback',
      sample: { total_prs_fetched: 5, non_mirror_prs: 5, closed_unmerged_in_sample: 1, raw_window_days: badWin },
      agent_footprint: { agent_or_bot_prs: 1, agent_share_pct: 20, agent_abandon_rate: 0.2, overall_abandon_rate: 0.2 },
      forensics: { explicit_reverts: 0, churned_pr_count: 0, zombie_green_sample_size: 0, zombie_green_pct: null },
    });
    assert.equal(fallbackWin.sample.raw_window_days, 30, `Expected 30d fallback for badWin=${String(badWin)}`);
    assert.equal(fallbackWin.burn.window_capped, false);
    assert.equal(fallbackWin.burn.monthly_scale_factor, 1);
  }
});

test('fetchGitHubRepoForensics paginates /reviews past 100 items so page-2 approvals are not dropped', async () => {
  const fakeFetch = async (url) => {
    const h = { 'x-ratelimit-remaining': '4900', 'x-ratelimit-limit': '5000' };
    if (url.endsWith('/repos/acme/big')) return new Response(JSON.stringify({ full_name: 'acme/big', stargazers_count: 10 }), { status: 200, headers: h });
    if (url.includes('/pulls?state=closed')) {
      return new Response(JSON.stringify([
        { number: 7, title: 'feat: large', state: 'closed', merged_at: '2026-12-20T10:00:00Z', created_at: '2026-12-19T10:00:00Z', user: { login: 'dev', type: 'User' } },
      ]), { status: 200, headers: h });
    }
    if (url.includes('/pulls/7/files') && url.endsWith('&page=1')) {
      return new Response(JSON.stringify([{ filename: 'src/a.js', patch: '@@ -1,2 +1,3 @@' }]), { status: 200, headers: h });
    }
    if (url.includes('/pulls/7/reviews') && url.endsWith('&page=1')) {
      const comments = Array.from({ length: 100 }, (_, i) => ({
        user: { login: `commenter${i}`, type: 'User' },
        state: 'COMMENTED',
        submitted_at: '2026-12-20T09:00:00Z',
      }));
      return new Response(JSON.stringify(comments), { status: 200, headers: h });
    }
    if (url.includes('/pulls/7/reviews') && url.endsWith('&page=2')) {
      return new Response(JSON.stringify([
        { user: { login: 'staff-reviewer', type: 'User' }, state: 'APPROVED', submitted_at: '2026-12-20T09:50:00Z' },
      ]), { status: 200, headers: h });
    }
    return new Response('[]', { status: 200, headers: h });
  };
  const rep = await fetchGitHubRepoForensics('acme/big', { fetchImpl: fakeFetch, detailLimit: 5 });
  assert.equal(rep.forensics.zombie_green_unreviewed_merged, 0, 'Page-2 human approval must prevent false Zombie-Green');
  assert.equal(rep.forensics.zombie_green_sample_size, 1);
});

test('fetchGitHubRepoForensics samples merged PRs chronologically without AI/revert selection bias', async () => {
  const fetchedDetails = [];
  const fakeFetch = async (url) => {
    const h = { 'x-ratelimit-remaining': '4900', 'x-ratelimit-limit': '5000' };
    if (url.endsWith('/repos/acme/unbiased')) return new Response(JSON.stringify({ full_name: 'acme/unbiased' }), { status: 200, headers: h });
    if (url.includes('/pulls?state=closed')) {
      return new Response(JSON.stringify([
        { number: 20, title: 'feat: newer human pr', state: 'closed', merged_at: '2026-12-26T10:00:00Z', created_at: '2026-12-26T09:00:00Z', user: { login: 'alice', type: 'User' } },
        { number: 10, title: 'Revert older bot pr', state: 'closed', merged_at: '2026-12-25T10:00:00Z', created_at: '2026-12-25T09:00:00Z', user: { login: 'claude-bot', type: 'Bot' } },
      ]), { status: 200, headers: h });
    }
    const m = url.match(/\/pulls\/(\d+)\/files/);
    if (m) fetchedDetails.push(Number(m[1]));
    return new Response('[]', { status: 200, headers: h });
  };
  await fetchGitHubRepoForensics('acme/unbiased', { fetchImpl: fakeFetch, detailLimit: 1 });
  assert.deepEqual(fetchedDetails, [20], 'Must inspect the most recent merged PR chronologically, not skip human PRs for older bot/revert PRs');
});
