import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import {
  classifyAuthor,
  DEFAULT_COST_ASSUMPTIONS,
  fetchGitHubRepoForensics,
} from '../public/analyzer.js';
import {
  generateGitHubActionYaml,
  generateMarkdownReport,
  generatePreCommitScript,
  generateSvgBadge,
} from '../public/guardrails.js';

const HIGH_SLOP_REPORT = {
  repo: 'acme/agent-service',
  burn: { slop_index: 68 },
  forensics: { zombie_green_pct: 60 },
  thrashing_file_hotspots: [{ file: 'src/queue.ts', touches: 5 }],
};

function extractActionScript(yml) {
  const lines = String(yml).split(/\r?\n/);
  const startIdx = lines.findIndex((l) => /^\s+script:\s*\|\s*$/.test(l));
  assert.ok(startIdx >= 0, 'Generated YAML must contain a script: | block');
  const indent = (lines[startIdx + 1] || '').match(/^(\s+)/)[1].length;
  const body = [];
  for (let i = startIdx + 1; i < lines.length; i++) {
    const line = lines[i];
    if (line.trim() === '') {
      body.push('');
      continue;
    }
    if (line.match(/^(\s*)/)[1].length < indent) break;
    body.push(line.slice(indent));
  }
  return body.join('\n');
}

function extractEnvDefaults(yml) {
  const env = {};
  const lines = String(yml).split(/\r?\n/);
  let inEnv = false;
  let envIndent = 0;
  for (const line of lines) {
    if (/^\s+env:\s*$/.test(line)) {
      inEnv = true;
      envIndent = line.match(/^(\s*)/)[1].length;
      continue;
    }
    if (inEnv) {
      if (line.trim() === '' || /^\s*#/.test(line)) continue;
      if (line.match(/^(\s*)/)[1].length <= envIndent) break;
      const m = line.trim().match(/^([A-Z0-9_]+):\s*"([^"]*)"$/);
      if (m) env[m[1]] = m[2];
    }
  }
  return env;
}

async function runActionGate(yml, { pr, fullPr, reviews = [], recentPrs = [], envOverrides = {} }) {
  const script = extractActionScript(yml);
  const env = { ...extractEnvDefaults(yml), ...envOverrides };
  const logs = { info: [], warning: [], notice: [], failed: [], fetchedFullPr: false };
  const core = {
    info: (m) => logs.info.push(String(m)),
    warning: (m) => logs.warning.push(String(m)),
    notice: (m) => logs.notice.push(String(m)),
    setFailed: (m) => logs.failed.push(String(m)),
  };
  const github = {
    rest: {
      pulls: {
        get: async () => {
          logs.fetchedFullPr = true;
          return { data: fullPr || pr };
        },
        list: 'pulls.list',
        listReviews: 'pulls.listReviews',
      },
    },
    paginate: Object.assign(
      async (endpoint) => (endpoint === 'pulls.listReviews' ? reviews : []),
      {
        iterator: (endpoint) => ({
          async *[Symbol.asyncIterator]() {
            if (endpoint === 'pulls.list') yield { data: recentPrs };
          },
        }),
      }
    ),
  };
  const context = { repo: { owner: 'acme', repo: 'agent-service' }, payload: { pull_request: pr } };
  const fn = new Function('github', 'context', 'core', 'process', `return (async () => {\n${script}\n})();`);
  await fn(github, context, core, { env });
  return logs;
}

function findPosixShell() {
  if (process.platform !== 'win32') return '/bin/sh';
  const candidates = [];
  try {
    const gitPath = execFileSync('where', ['git'], { encoding: 'utf8' }).split(/\r?\n/).find(Boolean);
    if (gitPath) {
      const gitRoot = path.resolve(path.dirname(gitPath), '..');
      candidates.push(path.join(gitRoot, 'bin', 'sh.exe'), path.join(gitRoot, 'usr', 'bin', 'sh.exe'));
    }
  } catch {
    // ignore
  }
  if (process.env.ProgramFiles) {
    candidates.push(
      path.join(process.env.ProgramFiles, 'Git', 'bin', 'sh.exe'),
      path.join(process.env.ProgramFiles, 'Git', 'usr', 'bin', 'sh.exe')
    );
  }
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return 'sh';
}

test('P1: generated pre-commit script blocks RSA, EC, OPENSSH, and generic PKCS#8 private key headers', () => {
  const shExe = findPosixShell();
  const scriptContent = generatePreCommitScript(HIGH_SLOP_REPORT, { stack: 'claude-code' });
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'prburn-privkey-test-'));

  try {
    execFileSync('git', ['init', '-q'], { cwd: tmpDir });
    execFileSync('git', ['config', 'user.email', 'test@example.invalid'], { cwd: tmpDir });
    execFileSync('git', ['config', 'user.name', 'Test User'], { cwd: tmpDir });

    const hookPath = path.join(tmpDir, 'prburn-precommit.sh');
    fs.writeFileSync(hookPath, scriptContent.replace(/\r\n/g, '\n'), { mode: 0o755 });

    const runHook = () =>
      spawnSync(shExe, [hookPath], {
        cwd: tmpDir,
        encoding: 'utf8',
        env: { ...process.env },
      });

    // Build synthetic PEM headers at runtime so this test file contains zero literal key headers
    const headers = [
      ['RSA', ['-----BEGIN', 'RSA', 'PRIVATE', 'KEY-----'].join(' ')],
      ['EC', ['-----BEGIN', 'EC', 'PRIVATE', 'KEY-----'].join(' ')],
      ['OPENSSH', ['-----BEGIN', 'OPENSSH', 'PRIVATE', 'KEY-----'].join(' ')],
      ['PKCS8', ['-----BEGIN', 'PRIVATE', 'KEY-----'].join(' ')],
    ];

    for (const [label, header] of headers) {
      const fname = `fixture_${label.toLowerCase()}.pem`;
      fs.writeFileSync(path.join(tmpDir, fname), `${header}\nFAKE_TEST_BODY_NOT_A_REAL_KEY\n`, 'utf8');
      execFileSync('git', ['add', fname], { cwd: tmpDir });
      const res = runHook();
      assert.notEqual(res.status, 0, `${label} private key header must be blocked by pre-commit hook`);
      assert.match(res.stderr, /BLOCKED: Potential secret or private key/i, `${label}: expected secret block message`);
      execFileSync('git', ['reset', '-q', 'HEAD', '--', fname], { cwd: tmpDir });
      fs.unlinkSync(path.join(tmpDir, fname));
    }

    // Clean non-secret file still passes
    fs.writeFileSync(path.join(tmpDir, 'ok.js'), 'export const safe = 42;\n', 'utf8');
    execFileSync('git', ['add', 'ok.js'], { cwd: tmpDir });
    const cleanRes = runHook();
    assert.equal(cleanRes.status, 0, `Clean file should pass pre-commit hook: ${cleanRes.stderr}`);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('P2-1 (PB1): generateSvgBadge and generateMarkdownReport treat empty or whitespace slop_index as unscored N/A, not 0/100 (A)', () => {
  const baseReport = {
    repo: 'acme/unscored-repo',
    analyzed_at_utc: '2026-12-30T10:00:00.000Z',
    sample: { total_prs_fetched: 10, non_mirror_prs: 0, detailed_prs_with_diffs: 0, closed_unmerged_in_sample: 0, raw_window_days: 30 },
    agent_footprint: { agent_or_bot_prs: 0, agent_share_pct: 0, agent_closed_unmerged: 0, agent_abandon_rate: 0, overall_abandon_rate: 0 },
    forensics: { explicit_reverts: 0, exact_hunk_overlap_pairs_48h: 0, endogenous_churn_alpha: 0, zombie_green_unreviewed_merged: 0, zombie_green_sample_size: 0, zombie_green_pct: null },
  };

  for (const emptyVal of ['', '   ', '\t\n']) {
    const svg = generateSvgBadge({ repo: 'acme/unscored-repo', burn: { slop_index: emptyVal, total_monthly_burn_usd: 0 } });
    assert.match(svg, /Slop N\/A · Unscored/, `Expected N/A badge for slop_index=${JSON.stringify(emptyVal)}`);
    assert.match(svg, /fill="#4C525C"/);
    assert.equal(svg.includes('0/100 (A)'), false, `Empty slop_index=${JSON.stringify(emptyVal)} must not render 0/100 (A)`);

    const optSvg = generateSvgBadge({ repo: 'acme/unscored-repo' }, { slop: emptyVal, burn: 0 });
    assert.match(optSvg, /Slop N\/A · Unscored/);
    assert.equal(optSvg.includes('0/100 (A)'), false);

    const md = generateMarkdownReport({
      ...baseReport,
      burn: { slop_index: emptyVal, total_monthly_burn_usd: 0, annual_burn_usd: 0, observed_sample_burn_usd: 0, monthly_scale_factor: 1 },
    });
    assert.match(md, /\*\*Slop Index:\*\* \*\*N\/A\*\*/);
    assert.match(md, /slop=na&burn=0/);
    assert.equal(md.includes('**0/100**'), false, `Empty slop_index=${JSON.stringify(emptyVal)} must not render **0/100**`);
    assert.equal(md.includes('slop=0'), false, `Empty slop_index=${JSON.stringify(emptyVal)} must not emit slop=0`);
  }

  // Genuine numeric 0 still renders as 0/100 (A)
  const zeroSvg = generateSvgBadge({ repo: 'acme/clean', burn: { slop_index: 0, total_monthly_burn_usd: 0 } });
  assert.match(zeroSvg, /Slop 0\/100 \(A\)/);
  const zeroMd = generateMarkdownReport({
    ...baseReport,
    burn: { slop_index: 0, grade: 'A', total_monthly_burn_usd: 0, annual_burn_usd: 0, observed_sample_burn_usd: 0, monthly_scale_factor: 1 },
  });
  assert.match(zeroMd, /\*\*Slop Index:\*\* \*\*0\/100\*\*/);
  assert.match(zeroMd, /slop=0&burn=0/);
});

test('P2-2 (PB2/PB6): generated Action LOOP_SCOPE="author" matches author logins case-insensitively', async () => {
  const yml = generateGitHubActionYaml(HIGH_SLOP_REPORT, { stack: 'claude-code' });
  const nowIso = new Date().toISOString();

  // Mixed-case login variants of the same bot must all count toward the 24h loop cap (MAX_BOT_PRS_24H = 4)
  const mixedCasePrs = [
    { number: 301, user: { login: 'claude[bot]', type: 'Bot' }, created_at: nowIso },
    { number: 302, user: { login: 'CLAUDE[BOT]', type: 'Bot' }, created_at: nowIso },
    { number: 303, user: { login: 'Claude[bot]', type: 'Bot' }, created_at: nowIso },
    { number: 304, user: { login: 'cLaUdE[bot]', type: 'Bot' }, created_at: nowIso },
    { number: 305, user: { login: 'claude[BOT]', type: 'Bot' }, created_at: nowIso },
  ];

  const blocked = await runActionGate(yml, {
    pr: {
      number: 305,
      user: { login: 'Claude[bot]', type: 'Bot' },
      head: { ref: 'claude/fix-loop' },
      body: '',
      changed_files: 2,
      additions: 10,
      deletions: 4,
    },
    recentPrs: mixedCasePrs,
    reviews: [{ user: { login: 'alice', type: 'User' }, state: 'APPROVED', submitted_at: nowIso }],
  });
  assert.equal(blocked.failed.length, 1, 'Mixed-case same-author PR storm must trip LOOP_SCOPE="author" breaker');
  assert.match(blocked.failed[0], /Loop Circuit Breaker \(author\)/i);

  // Other bot authors still must NOT count under LOOP_SCOPE="author"
  const otherAuthorPrs = [
    { number: 401, user: { login: 'claude[bot]', type: 'Bot' }, created_at: nowIso },
    { number: 402, user: { login: 'codex[bot]', type: 'Bot' }, created_at: nowIso },
    { number: 403, user: { login: 'codex[bot]', type: 'Bot' }, created_at: nowIso },
    { number: 404, user: { login: 'codex[bot]', type: 'Bot' }, created_at: nowIso },
    { number: 405, user: { login: 'codex[bot]', type: 'Bot' }, created_at: nowIso },
    { number: 406, user: { login: 'codex[bot]', type: 'Bot' }, created_at: nowIso },
  ];
  const allowed = await runActionGate(yml, {
    pr: {
      number: 401,
      user: { login: 'Claude[bot]', type: 'Bot' },
      head: { ref: 'claude/small' },
      body: '',
      changed_files: 2,
      additions: 10,
      deletions: 4,
    },
    recentPrs: otherAuthorPrs,
    reviews: [{ user: { login: 'alice', type: 'User' }, state: 'APPROVED', submitted_at: nowIso }],
  });
  assert.deepEqual(allowed.failed, [], 'Different bot author PRs must not trip LOOP_SCOPE="author"');
});

test('P2-3 (PB2): [bot] suffix matching is case-insensitive in both analyzer.js and generated GitHub Action', async () => {
  for (const login of ['Dependabot[BOT]', 'Renovate[Bot]', 'Mergify[BoT]']) {
    const cls = classifyAuthor({ user: { login, type: 'User' }, head: { ref: 'deps/bump' }, body: '' }, 'acme/app');
    assert.equal(cls.kind, 'dep_or_mirror_bot', `analyzer.classifyAuthor must classify ${login} (type=User) as dep_or_mirror_bot`);
  }

  const yml = generateGitHubActionYaml(HIGH_SLOP_REPORT, { stack: 'claude-code' });
  for (const login of ['Dependabot[BOT]', 'Renovate[Bot]', 'Mergify[BoT]']) {
    const res = await runActionGate(yml, {
      pr: {
        number: 501,
        user: { login, type: 'User' },
        head: { ref: 'dependabot/npm/pkg' },
        body: 'Bumps package.',
        changed_files: 90,
        additions: 2500,
        deletions: 800,
      },
      reviews: [],
    });
    assert.deepEqual(res.failed, [], `Generated Action must exclude ${login} (type=User) as dep_or_mirror_bot`);
  }
});

test('P2-4 (PB3): generateMarkdownReport guards malformed burn.assumptions against NaN/Infinity with DEFAULT_COST_ASSUMPTIONS fallback', () => {
  const baseReport = {
    repo: 'acme/malformed-assumptions',
    analyzed_at_utc: '2026-12-30T10:00:00.000Z',
    sample: { total_prs_fetched: 20, non_mirror_prs: 20, detailed_prs_with_diffs: 10, closed_unmerged_in_sample: 4, raw_window_days: 30 },
    agent_footprint: { agent_or_bot_prs: 5, agent_share_pct: 25, agent_closed_unmerged: 2, agent_abandon_rate: 0.4, overall_abandon_rate: 0.2 },
    forensics: { explicit_reverts: 1, exact_hunk_overlap_pairs_48h: 1, endogenous_churn_alpha: 0.1, zombie_green_unreviewed_merged: 2, zombie_green_sample_size: 10, zombie_green_pct: 20 },
  };

  const malformedAssumptionsCases = [
    {
      ciCostPerMinUsd: 'not-a-number',
      ciMinutesPerRun: Number.NaN,
      ciRunsPerPr: Number.POSITIVE_INFINITY,
      reviewerHourlyUsd: '',
      reviewerMinutesPerPr: null,
      revertMultiplier: 'bad',
    },
    {
      ciCostPerMinUsd: Number.NaN,
      ciMinutesPerRun: -5,
      ciRunsPerPr: 0,
      reviewerHourlyUsd: Number.NEGATIVE_INFINITY,
      reviewerMinutesPerPr: Number.POSITIVE_INFINITY,
      revertMultiplier: undefined,
    },
  ];

  for (const badAssumptions of malformedAssumptionsCases) {
    const md = generateMarkdownReport({
      ...baseReport,
      burn: {
        slop_index: 35,
        grade: 'C',
        verdict: 'Elevated',
        observed_sample_burn_usd: 250,
        total_monthly_burn_usd: 250,
        annual_burn_usd: 3000,
        monthly_scale_factor: 1,
        assumptions: badAssumptions,
      },
    });
    assert.equal(/\bNaN\b|\bInfinity\b/i.test(md), false, `Markdown must never contain NaN or Infinity:\n${md}`);
    assert.match(md, new RegExp(`\\$${DEFAULT_COST_ASSUMPTIONS.ciCostPerMinUsd.toFixed(3)}\\/min`));
    assert.match(md, new RegExp(`${DEFAULT_COST_ASSUMPTIONS.ciMinutesPerRun} min`));
    assert.match(md, new RegExp(`${DEFAULT_COST_ASSUMPTIONS.ciRunsPerPr} runs\\/PR`));
    assert.match(md, new RegExp(`\\$${DEFAULT_COST_ASSUMPTIONS.reviewerHourlyUsd}\\/hr`));
    assert.match(md, new RegExp(`${DEFAULT_COST_ASSUMPTIONS.reviewerMinutesPerPr} min\\/PR`));
    assert.match(md, new RegExp(`${DEFAULT_COST_ASSUMPTIONS.revertMultiplier}×`));
  }
});

test('P2-5 (PB4): fetchGitHubRepoForensics attaches .status on 404 and 401 so mid-scan errors record HTTP_404/HTTP_401 instead of NETWORK_ERROR', async () => {
  const okH = { 'x-ratelimit-remaining': '50', 'x-ratelimit-limit': '60' };
  const makePrList = () => [
    { number: 1, title: 'feat: one', state: 'closed', merged_at: '2026-12-20T10:00:00Z', created_at: '2026-12-20T08:00:00Z', user: { login: 'alice', type: 'User' }, head: { ref: 'feat/1' } },
    { number: 2, title: 'feat: two', state: 'closed', merged_at: '2026-12-21T10:00:00Z', created_at: '2026-12-21T08:00:00Z', user: { login: 'bob', type: 'User' }, head: { ref: 'feat/2' } },
  ];

  // Mid-scan HTTP 404 on PR #2 details
  const report404 = await fetchGitHubRepoForensics('acme/midscan-404', {
    prLimit: 5,
    detailLimit: 5,
    fetchImpl: async (url) => {
      if (url.endsWith('/repos/acme/midscan-404')) return new Response(JSON.stringify({ full_name: 'acme/midscan-404' }), { status: 200, headers: okH });
      if (url.includes('/pulls?state=closed')) return new Response(JSON.stringify(makePrList()), { status: 200, headers: okH });
      if (url.includes('/pulls/1/files')) return new Response(JSON.stringify([{ filename: 'src/a.js', patch: '@@ -1,2 +1,4 @@' }]), { status: 200, headers: okH });
      if (url.includes('/pulls/1/reviews')) return new Response(JSON.stringify([]), { status: 200, headers: okH });
      if (url.includes('/pulls/2/')) return new Response(JSON.stringify({ message: 'Not Found' }), { status: 404, headers: okH });
      return new Response('[]', { status: 200, headers: okH });
    },
  });
  assert.equal(report404.scan_completeness.partial, true);
  assert.equal(report404.scan_completeness.fetched_detail_prs, 1);
  assert.equal(report404.scan_completeness.failed_detail_prs, 1);
  assert.ok(report404.scan_completeness.failure_reasons.includes('HTTP_404'), `Expected HTTP_404 in ${JSON.stringify(report404.scan_completeness.failure_reasons)}`);
  assert.equal(report404.scan_completeness.failure_reasons.includes('NETWORK_ERROR'), false, '404 must not be mislabeled NETWORK_ERROR');

  // Mid-scan HTTP 401 on PR #2 details
  const report401 = await fetchGitHubRepoForensics('acme/midscan-401', {
    prLimit: 5,
    detailLimit: 5,
    fetchImpl: async (url) => {
      if (url.endsWith('/repos/acme/midscan-401')) return new Response(JSON.stringify({ full_name: 'acme/midscan-401' }), { status: 200, headers: okH });
      if (url.includes('/pulls?state=closed')) return new Response(JSON.stringify(makePrList()), { status: 200, headers: okH });
      if (url.includes('/pulls/1/files')) return new Response(JSON.stringify([{ filename: 'src/a.js', patch: '@@ -1,2 +1,4 @@' }]), { status: 200, headers: okH });
      if (url.includes('/pulls/1/reviews')) return new Response(JSON.stringify([]), { status: 200, headers: okH });
      if (url.includes('/pulls/2/')) return new Response(JSON.stringify({ message: 'Bad credentials' }), { status: 401, headers: okH });
      return new Response('[]', { status: 200, headers: okH });
    },
  });
  assert.equal(report401.scan_completeness.partial, true);
  assert.equal(report401.scan_completeness.fetched_detail_prs, 1);
  assert.equal(report401.scan_completeness.failed_detail_prs, 1);
  assert.ok(report401.scan_completeness.failure_reasons.includes('HTTP_401'), `Expected HTTP_401 in ${JSON.stringify(report401.scan_completeness.failure_reasons)}`);
  assert.equal(report401.scan_completeness.failure_reasons.includes('NETWORK_ERROR'), false, '401 must not be mislabeled NETWORK_ERROR');

  // Top-level 404 and 401 errors also preserve numeric .status
  await assert.rejects(
    () =>
      fetchGitHubRepoForensics('acme/missing-repo', {
        fetchImpl: async () => new Response(JSON.stringify({ message: 'Not Found' }), { status: 404, headers: okH }),
      }),
    (err) => err instanceof Error && err.status === 404
  );
  await assert.rejects(
    () =>
      fetchGitHubRepoForensics('acme/private-repo', {
        token: 'bad-token-fixture',
        fetchImpl: async () => new Response(JSON.stringify({ message: 'Bad credentials' }), { status: 401, headers: okH }),
      }),
    (err) => err instanceof Error && err.status === 401
  );
});
