import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_COST_ASSUMPTIONS,
  analyzePrDataset,
  classifyAuthor,
  computeBurnEstimate,
  fetchGitHubRepoForensics,
  hunksOverlap,
  isNoiseFile,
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

test('classifyAuthor separates dep/mirror bots, coding-agent bots, AI body/branch signals, and avoids repo self-match false positives', () => {
  assert.equal(classifyAuthor({ user: { login: 'dependabot[bot]', type: 'Bot' } }).kind, 'dep_or_mirror_bot');
  assert.equal(classifyAuthor({ user: { login: 'renovate[bot]', type: 'Bot' } }).kind, 'dep_or_mirror_bot');
  assert.equal(classifyAuthor({ user: { login: 'mergify[bot]', type: 'Bot' } }).kind, 'dep_or_mirror_bot');

  assert.equal(classifyAuthor({ user: { login: 'devin-ai-integration[bot]', type: 'Bot' } }).kind, 'coding_agent_bot');
  assert.equal(classifyAuthor({ user: { login: 'codex-bot', type: 'User' } }).kind, 'coding_agent_bot');

  assert.equal(
    classifyAuthor({
      user: { login: 'alice', type: 'User' },
      body: 'Refactored queue.\nCo-Authored-By: Claude <noreply@anthropic.com>',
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
  assert.ok(report.burn.total_monthly_burn_usd > 0);
});

test('edge cases: 0 PRs, malformed PRs, and negative cost assumptions stay finite and non-negative', () => {
  const empty = analyzePrDataset({ full_name: 'acme/empty', stargazers_count: -10 }, [], {});
  assert.equal(empty.stars, 0);
  assert.equal(empty.burn.slop_index, 0);
  assert.equal(empty.burn.total_monthly_burn_usd, 0);
  assert.equal(empty.burn.grade, 'N/A');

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
