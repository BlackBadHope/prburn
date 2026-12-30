import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { generateGitHubActionYaml, generatePreCommitScript } from '../public/guardrails.js';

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
  candidates.push('C:\\Program Files\\Git\\bin\\sh.exe', 'C:\\Program Files\\Git\\usr\\bin\\sh.exe');
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return 'sh';
}

test('PB6: generated GitHub Action script enforces allow/block across real event fixtures (human devinsmith, dependabot[bot], bot storms, chronological reviews)', async () => {
  const yml = generateGitHubActionYaml(HIGH_SLOP_REPORT, { stack: 'claude-code' });

  // 1. ALLOW: human devinsmith with large PR + human approval from claudemir
  const humanAllow = await runActionGate(yml, {
    pr: {
      number: 10,
      user: { login: 'devinsmith', type: 'User' },
      head: { ref: 'feat/human-refactor' },
      body: 'Clean human refactor.',
      changed_files: 40,
      additions: 1100,
      deletions: 400,
    },
    reviews: [{ user: { login: 'claudemir', type: 'User' }, state: 'APPROVED', submitted_at: '2026-12-20T10:00:00Z' }],
  });
  assert.deepEqual(humanAllow.failed, []);

  // 2. ALLOW: dependabot[bot] (both type=Bot and missing/User type) excluded from AI diff budget and Zombie-Green
  for (const depUser of [
    { login: 'dependabot[bot]', type: 'Bot' },
    { login: 'dependabot[bot]', type: 'User' },
    { login: 'renovate[bot]', type: 'Bot' },
  ]) {
    const depAllow = await runActionGate(yml, {
      pr: {
        number: 11,
        user: depUser,
        head: { ref: 'dependabot/npm/lodash' },
        body: 'Bumps lodash.',
        changed_files: 100,
        additions: 3000,
        deletions: 1000,
      },
      reviews: [],
    });
    assert.deepEqual(depAllow.failed, [], `Expected dep bot ${depUser.login} (${depUser.type}) to be allowed`);
  }

  // 3. BLOCK: coding-agent bot exceeding diff budget
  const botOversized = await runActionGate(yml, {
    pr: {
      number: 12,
      user: { login: 'devin-ai-integration[bot]', type: 'Bot' },
      head: { ref: 'devin/big-dump' },
      body: '',
      changed_files: 35,
      additions: 900,
      deletions: 100,
    },
    reviews: [{ user: { login: 'devinsmith', type: 'User' }, state: 'APPROVED', submitted_at: '2026-12-20T10:00:00Z' }],
  });
  assert.equal(botOversized.failed.length, 1);
  assert.match(botOversized.failed[0], /Diff Budget exceeded/i);

  // 4. BLOCK: 24h bot PR storm exceeding MAX_BOT_PRS_24H (4)
  const nowIso = new Date().toISOString();
  const stormPrs = Array.from({ length: 6 }, (_, i) => ({
    number: 200 + i,
    user: { login: 'claude[bot]', type: 'Bot' },
    created_at: nowIso,
  }));
  const botStorm = await runActionGate(yml, {
    pr: {
      number: 205,
      user: { login: 'claude[bot]', type: 'Bot' },
      head: { ref: 'claude/storm' },
      body: '',
      changed_files: 2,
      additions: 10,
      deletions: 5,
    },
    recentPrs: stormPrs,
    reviews: [{ user: { login: 'devinsmith', type: 'User' }, state: 'APPROVED', submitted_at: nowIso }],
  });
  assert.equal(botStorm.failed.length, 1);
  assert.match(botStorm.failed[0], /Loop Circuit Breaker/i);

  // 5. BLOCK: Zombie-Green with out-of-order chronological reviews (newer CHANGES_REQUESTED before older APPROVED in array)
  const outOfOrderSuperseded = await runActionGate(yml, {
    pr: {
      number: 13,
      user: { login: 'devinsmith', type: 'User' },
      head: { ref: 'feat/small' },
      body: '',
      changed_files: 2,
      additions: 20,
      deletions: 5,
    },
    reviews: [
      { user: { login: 'alice', type: 'User' }, state: 'CHANGES_REQUESTED', submitted_at: '2026-12-20T12:00:00Z' },
      { user: { login: 'alice', type: 'User' }, state: 'APPROVED', submitted_at: '2026-12-20T10:00:00Z' },
    ],
  });
  assert.equal(
    outOfOrderSuperseded.failed.length,
    1,
    'Out-of-order reviews must sort by submitted_at so newer CHANGES_REQUESTED supersedes older APPROVED'
  );
  assert.match(outOfOrderSuperseded.failed[0], /Zombie-Green Guard/i);

  // 6. ALLOW: out-of-order reviews where APPROVED is strictly newer than CHANGES_REQUESTED
  const outOfOrderApproved = await runActionGate(yml, {
    pr: {
      number: 14,
      user: { login: 'devinsmith', type: 'User' },
      head: { ref: 'feat/small' },
      body: '',
      changed_files: 2,
      additions: 20,
      deletions: 5,
    },
    reviews: [
      { user: { login: 'alice', type: 'User' }, state: 'APPROVED', submitted_at: '2026-12-20T14:00:00Z' },
      { user: { login: 'alice', type: 'User' }, state: 'CHANGES_REQUESTED', submitted_at: '2026-12-20T10:00:00Z' },
    ],
  });
  assert.deepEqual(outOfOrderApproved.failed, []);

  // 7. BLOCK: pull_request_review payload missing changed_files hydrates full PR via pulls.get
  const hydratedBlock = await runActionGate(yml, {
    pr: { number: 15, user: { login: 'codex-bot', type: 'User' } },
    fullPr: {
      number: 15,
      user: { login: 'codex-bot', type: 'User' },
      head: { ref: 'codex/auto' },
      body: '',
      changed_files: 40,
      additions: 1000,
      deletions: 200,
    },
    reviews: [],
  });
  assert.equal(hydratedBlock.fetchedFullPr, true);
  assert.equal(hydratedBlock.failed.length, 1);
  assert.match(hydratedBlock.failed[0], /Diff Budget exceeded/i);
});

test('PB6: generated scripts/prburn-precommit.sh executes cleanly in real git fixtures (allow clean, block oversized/anti-theater/CRLF/secrets)', () => {
  const shExe = findPosixShell();
  const scriptContent = generatePreCommitScript(HIGH_SLOP_REPORT, { stack: 'claude-code' });
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'prburn-precommit-test-'));

  try {
    execFileSync('git', ['init', '-q'], { cwd: tmpDir });
    execFileSync('git', ['config', 'user.email', 'test@example.invalid'], { cwd: tmpDir });
    execFileSync('git', ['config', 'user.name', 'Test User'], { cwd: tmpDir });

    const hookPath = path.join(tmpDir, 'prburn-precommit.sh');
    fs.writeFileSync(hookPath, scriptContent.replace(/\r\n/g, '\n'), { mode: 0o755 });

    const runHook = (extraEnv = {}) =>
      spawnSync(shExe, [hookPath], {
        cwd: tmpDir,
        encoding: 'utf8',
        env: { ...process.env, ...extraEnv },
      });

    // 1. ALLOW: nothing staged
    const emptyRes = runHook();
    assert.equal(emptyRes.status, 0, `Empty stage should pass: ${emptyRes.stderr}`);

    // 2. ALLOW: clean small staged file
    fs.writeFileSync(path.join(tmpDir, 'clean.js'), 'export const sum = (a, b) => a + b;\n');
    execFileSync('git', ['add', 'clean.js'], { cwd: tmpDir });
    const cleanRes = runHook();
    assert.equal(cleanRes.status, 0, `Clean small diff should pass: ${cleanRes.stderr}`);
    assert.match(cleanRes.stdout, /Pre-commit gate passed/i);

    // 3. BLOCK: anti-theater test.skip(
    fs.writeFileSync(path.join(tmpDir, 'bad_test.js'), "test.skip('should work', () => {});\n");
    execFileSync('git', ['add', 'bad_test.js'], { cwd: tmpDir });
    const skipRes = runHook();
    assert.notEqual(skipRes.status, 0, 'test.skip( must be blocked');
    assert.match(skipRes.stderr, /BLOCKED: Detected test-skip or lint-disable/i);
    execFileSync('git', ['reset', '-q', 'HEAD', '--', 'bad_test.js'], { cwd: tmpDir });
    fs.unlinkSync(path.join(tmpDir, 'bad_test.js'));

    // 4. BLOCK: anti-theater # noqa with CRLF line ending (Windows developer edge case)
    fs.writeFileSync(path.join(tmpDir, 'crlf_noqa.py'), 'x = 1  # noqa\r\n');
    execFileSync('git', ['add', 'crlf_noqa.py'], { cwd: tmpDir });
    const crlfRes = runHook();
    assert.notEqual(crlfRes.status, 0, 'CRLF # noqa must be blocked');
    assert.match(crlfRes.stderr, /BLOCKED: Detected test-skip or lint-disable/i);
    execFileSync('git', ['reset', '-q', 'HEAD', '--', 'crlf_noqa.py'], { cwd: tmpDir });
    fs.unlinkSync(path.join(tmpDir, 'crlf_noqa.py'));

    // 5. BLOCK: added line starting with "++ " containing test.skip(
    fs.writeFileSync(path.join(tmpDir, 'plus_line.js'), "++ test.skip('plus prefix', () => {});\n");
    execFileSync('git', ['add', 'plus_line.js'], { cwd: tmpDir });
    const plusRes = runHook();
    assert.notEqual(plusRes.status, 0, 'Line starting with ++ must not evade anti-theater check');
    execFileSync('git', ['reset', '-q', 'HEAD', '--', 'plus_line.js'], { cwd: tmpDir });
    fs.unlinkSync(path.join(tmpDir, 'plus_line.js'));

    // 6. BLOCK: synthetic secret token (built at runtime)
    const syntheticKey = ['sk', 'proj', 'TESTFIXTURE1234567890ABCDEF'].join('-');
    fs.writeFileSync(path.join(tmpDir, 'leak.txt'), `API_KEY=${syntheticKey}\n`);
    execFileSync('git', ['add', 'leak.txt'], { cwd: tmpDir });
    const secretRes = runHook();
    assert.notEqual(secretRes.status, 0, 'Secret token must be blocked');
    assert.match(secretRes.stderr, /BLOCKED: Potential secret or private key/i);
    execFileSync('git', ['reset', '-q', 'HEAD', '--', 'leak.txt'], { cwd: tmpDir });
    fs.unlinkSync(path.join(tmpDir, 'leak.txt'));

    // 7. BLOCK oversized diff (>600 lines) & ALLOW with PRBURN_ALLOW_LARGE=1
    const bigContent = Array.from({ length: 650 }, (_, i) => `export const v${i} = ${i};`).join('\n') + '\n';
    fs.writeFileSync(path.join(tmpDir, 'big.js'), bigContent);
    execFileSync('git', ['add', 'big.js'], { cwd: tmpDir });
    const bigBlocked = runHook();
    assert.notEqual(bigBlocked.status, 0, 'Oversized staged diff must be blocked');
    assert.match(bigBlocked.stderr, /BLOCKED: Staged diff too large/i);

    const bigOverride = runHook({ PRBURN_ALLOW_LARGE: '1' });
    assert.equal(bigOverride.status, 0, `PRBURN_ALLOW_LARGE=1 should allow oversized diff: ${bigOverride.stderr}`);
    assert.match(bigOverride.stderr, /PRBURN_ALLOW_LARGE=1 override active/i);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('PB6: generated workflow YAML passes actionlint when installed and contains clean YAML structure', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'prburn-yml-test-'));
  try {
    const wfDir = path.join(tmpDir, '.github', 'workflows');
    fs.mkdirSync(wfDir, { recursive: true });
    const wfFile = path.join(wfDir, 'prburn-gate.yml');
    const yml = generateGitHubActionYaml(HIGH_SLOP_REPORT, { stack: 'claude-code' });
    fs.writeFileSync(wfFile, yml, 'utf8');

    assert.equal(yml.includes('\t'), false, 'Generated YAML must not contain raw tab indentation');
    assert.match(yml, /^name: PRBurn Guardrail Gate$/m);
    assert.match(yml, /^jobs:$/m);

    // If actionlint is installed in PATH (e.g. CI or developer machine), run it live!
    const probe = spawnSync('actionlint', ['-version'], { encoding: 'utf8' });
    if (probe.status === 0) {
      const lint = spawnSync('actionlint', [wfFile], { encoding: 'utf8' });
      assert.equal(lint.status, 0, `actionlint failed on generated prburn-gate.yml:\n${lint.stdout}\n${lint.stderr}`);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
