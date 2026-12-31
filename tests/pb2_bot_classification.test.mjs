import test from 'node:test';
import assert from 'node:assert/strict';
import {
  AGENT_BOT_LOGIN_SOURCE,
  classifyAuthor,
  countNetHumanApprovals,
} from '../public/analyzer.js';
import { generateGitHubActionYaml } from '../public/guardrails.js';

function extractActionScript(yml) {
  const lines = String(yml).split(/\r?\n/);
  const startIdx = lines.findIndex((l) => /^\s+script:\s*\|\s*$/.test(l));
  assert.ok(startIdx >= 0, 'Generated YAML must contain a script: | block');
  const firstBody = lines[startIdx + 1] || '';
  const indentMatch = firstBody.match(/^(\s+)/);
  assert.ok(indentMatch, 'Expected indented script body');
  const indent = indentMatch[1].length;
  const body = [];
  for (let i = startIdx + 1; i < lines.length; i++) {
    const line = lines[i];
    if (line.trim() === '') {
      body.push('');
      continue;
    }
    const lead = line.match(/^(\s*)/)[1].length;
    if (lead < indent) break;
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
      const ind = line.match(/^(\s*)/)[1].length;
      if (ind <= envIndent) break;
      const m = line.trim().match(/^([A-Z0-9_]+):\s*"([^"]*)"$/);
      if (m) env[m[1]] = m[2];
    }
  }
  return env;
}

async function runGeneratedGate(yml, { pr, reviews = [], recentPrs = [], envOverrides = {} }) {
  const script = extractActionScript(yml);
  const env = { ...extractEnvDefaults(yml), ...envOverrides };
  const logs = { info: [], warning: [], notice: [], failed: [] };
  const core = {
    info: (m) => logs.info.push(String(m)),
    warning: (m) => logs.warning.push(String(m)),
    notice: (m) => logs.notice.push(String(m)),
    setFailed: (m) => logs.failed.push(String(m)),
  };
  const github = {
    rest: {
      pulls: {
        get: async () => ({ data: pr }),
        list: 'pulls.list',
        listReviews: 'pulls.listReviews',
      },
    },
    paginate: Object.assign(
      async (endpoint) => {
        if (endpoint === 'pulls.listReviews') return reviews;
        return [];
      },
      {
        iterator: (endpoint) => ({
          async *[Symbol.asyncIterator]() {
            if (endpoint === 'pulls.list') {
              yield { data: recentPrs };
            }
          },
        }),
      }
    ),
  };
  const context = {
    repo: { owner: 'acme', repo: 'webapp' },
    payload: { pull_request: pr },
  };
  const runner = new Function('github', 'context', 'core', 'process', `return (async () => {\n${script}\n})();`);
  await runner(github, context, core, { env });
  return logs;
}

const INNOCENT_HUMAN_LOGINS = [
  'devinsmith',
  'claudemir',
  'copilot_fan',
  'codex_author',
  'cursorian',
  'swe_lead',
  'botanist',
  'claude_dev',
  'roosevelt',
  'clinesmith',
  'gemini_engineer',
  'aiderman',
  'not-a-bot',
  'my-chat-bot',
  'windsurfer99',
];

const REAL_CODING_BOTS = [
  { login: 'devin-ai-integration[bot]', type: 'Bot' },
  { login: 'claude[bot]', type: 'Bot' },
  { login: 'opencodejr[bot]', type: 'Bot' },
  { login: 'custom-org-helper', type: 'Bot' },
  { login: 'custom-agent[bot]', type: 'User' },
  { login: 'claude-bot', type: 'User' },
  { login: 'codex-bot', type: 'User' },
  { login: 'devin-bot', type: 'User' },
  { login: 'cursor-agent', type: 'User' },
  { login: 'coderabbitai', type: 'User' },
  { login: 'openhands-agent', type: 'User' },
  { login: 'roboclaw-bot', type: 'User' },
  { login: 'gemini-code-assist', type: 'User' },
  { login: 'bors-bot', type: 'User' },
];

test('PB2: AGENT_BOT_LOGIN_SOURCE and JS analyzer never misclassify human logins as bots while catching real bots', () => {
  const re = new RegExp(AGENT_BOT_LOGIN_SOURCE, 'i');

  for (const login of INNOCENT_HUMAN_LOGINS) {
    assert.equal(re.test(login), false, `AGENT_BOT_LOGIN_SOURCE must NOT match human login "${login}"`);
    const cls = classifyAuthor({ user: { login, type: 'User' }, head: { ref: 'feat/profile' }, body: 'Handwritten PR' }, 'acme/webapp');
    assert.equal(cls.kind, 'human_or_untagged', `classifyAuthor misclassified human "${login}" as ${cls.kind} (${cls.signal})`);

    const approvals = countNetHumanApprovals(
      [{ user: { login, type: 'User' }, state: 'APPROVED', submitted_at: '2026-12-20T10:00:00Z' }],
      'other-author'
    );
    assert.equal(approvals.humanApprovals, 1, `Human reviewer "${login}" must count as 1 valid human approval`);
  }

  for (const bot of REAL_CODING_BOTS) {
    const cls = classifyAuthor({ user: bot, head: { ref: 'chore/auto' }, body: '' }, 'acme/webapp');
    assert.equal(cls.kind, 'coding_agent_bot', `Expected coding_agent_bot for ${bot.login} (${bot.type}), got ${cls.kind}`);

    const approvals = countNetHumanApprovals(
      [{ user: bot, state: 'APPROVED', submitted_at: '2026-12-20T10:00:00Z' }],
      'other-author'
    );
    assert.equal(approvals.humanApprovals, 0, `Bot reviewer "${bot.login}" must NEVER count as human approval`);
  }

  for (const dep of [
    { login: 'dependabot[bot]', type: 'Bot' },
    { login: 'renovate[bot]', type: 'Bot' },
    { login: 'copybara-service[bot]', type: 'Bot' },
    { login: 'snyk-bot', type: 'User' },
  ]) {
    assert.equal(classifyAuthor({ user: dep }, 'acme/webapp').kind, 'dep_or_mirror_bot');
  }
});

test('PB2: generated GitHub Action allows human PRs/reviews (devinsmith, claudemir, etc.) and blocks real bots on oversized diffs or bot-only approvals', async () => {
  const highSlopReport = {
    repo: 'acme/webapp',
    burn: { slop_index: 65 },
    forensics: { zombie_green_pct: 50 },
    thrashing_file_hotspots: [{ file: 'src/app.js', touches: 4 }],
  };
  const yml = generateGitHubActionYaml(highSlopReport, { stack: 'claude-code' });

  // Every innocent human opening a 50-file / 1500-line PR with a human approval must PASS (not hit bot diff budget!)
  for (let i = 0; i < INNOCENT_HUMAN_LOGINS.length; i++) {
    const author = INNOCENT_HUMAN_LOGINS[i];
    const reviewer = INNOCENT_HUMAN_LOGINS[(i + 1) % INNOCENT_HUMAN_LOGINS.length];
    const logs = await runGeneratedGate(yml, {
      pr: {
        number: 100 + i,
        user: { login: author, type: 'User' },
        head: { ref: 'feat/big-refactor' },
        body: 'Normal human refactor.',
        changed_files: 50,
        additions: 1200,
        deletions: 300,
      },
      reviews: [{ user: { login: reviewer, type: 'User' }, state: 'APPROVED' }],
    });
    assert.deepEqual(
      logs.failed,
      [],
      `Generated GitHub Action falsely blocked human author="${author}" reviewed by "${reviewer}": ${logs.failed.join('; ')}`
    );
  }

  // Real bots opening oversized PRs must be BLOCKED by diff budget
  for (const bot of [
    { login: 'devin-ai-integration[bot]', type: 'Bot' },
    { login: 'claude[bot]', type: 'Bot' },
    { login: 'codex-bot', type: 'User' },
    { login: 'internal-ai-runner', type: 'Bot' },
  ]) {
    const logs = await runGeneratedGate(yml, {
      pr: {
        number: 500,
        user: bot,
        head: { ref: 'chore/auto' },
        body: '',
        changed_files: 50,
        additions: 1200,
        deletions: 300,
      },
      reviews: [{ user: { login: 'devinsmith', type: 'User' }, state: 'APPROVED' }],
    });
    assert.equal(logs.failed.length, 1, `Expected real bot ${bot.login} to fail diff budget`);
    assert.match(logs.failed[0], /Diff Budget exceeded/i);
  }

  // Bot-only approvals must be rejected by Zombie-Green guard
  const botOnlyLogs = await runGeneratedGate(yml, {
    pr: {
      number: 501,
      user: { login: 'devinsmith', type: 'User' },
      head: { ref: 'feat/small' },
      body: '',
      changed_files: 2,
      additions: 20,
      deletions: 5,
    },
    reviews: [
      { user: { login: 'coderabbitai[bot]', type: 'Bot' }, state: 'APPROVED' },
      { user: { login: 'claude-bot', type: 'User' }, state: 'APPROVED' },
    ],
  });
  assert.equal(botOnlyLogs.failed.length, 1);
  assert.match(botOnlyLogs.failed[0], /Zombie-Green Guard/i);
});
