#!/usr/bin/env node
/**
 * PRBurn — Fresh Empirical Benchmark Collector (Build-Time Only)
 * Uses authenticated `gh api` locally to collect 100% real, live-verified PR forensics
 * across 8 active flagship AI-coding repositories, analyzed through the exact same
 * `public/analyzer.js` engine used in the browser.
 *
 * Usage:
 *   node scripts/collect_benchmarks.mjs [--prs 60] [--detail 25]
 */

import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { analyzePrDataset, ANALYZER_VERSION, DEFAULT_COST_ASSUMPTIONS } from '../public/analyzer.js';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(__dirname, '..');

const DEFAULT_REPOS = [
  'openclaw/openclaw',
  'anomalyco/opencode',
  'anthropics/claude-code',
  'openai/codex',
  'OpenHands/OpenHands',
  'cline/cline',
  'Aider-AI/aider',
  'continuedev/continue',
];

async function ghApiJson(endpoint) {
  const { stdout } = await execFileAsync('gh', ['api', endpoint], {
    maxBuffer: 25 * 1024 * 1024,
  });
  return JSON.parse(stdout);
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

const REVERT_RE = /(^revert\b|\brevert\s+["'#]|\brollback\b|\bback\s*out\b)/i;
const BOT_HINT_RE = /(\[bot\]$|-bot$|copilot|devin|claude|codex|cursor|coderabbit|openhands|aider)/i;

async function collectRepo(repoSlug, { prLimit, detailLimit }) {
  console.error(`[PRBurn] Collecting ${repoSlug} (prs=${prLimit}, detail=${detailLimit})...`);
  const repoMeta = await ghApiJson(`repos/${repoSlug}`);
  const prs = await ghApiJson(
    `repos/${repoSlug}/pulls?state=all&sort=updated&direction=desc&per_page=${Math.min(100, prLimit)}`
  );

  // Prioritize bot/AI/revert PRs and merged PRs for diff & review forensics
  const prioritized = [
    ...prs.filter((p) => p.user?.type === 'Bot' || BOT_HINT_RE.test(p.user?.login || '') || REVERT_RE.test(p.title || '')),
    ...prs.filter((p) => Boolean(p.merged_at)),
    ...prs.filter((p) => !p.merged_at),
  ];

  const seen = new Set();
  const detailTargets = [];
  for (const p of prioritized) {
    if (seen.has(p.number)) continue;
    seen.add(p.number);
    detailTargets.push(p);
    if (detailTargets.length >= detailLimit) break;
  }

  const detailsMap = {};
  await runWithPool(detailTargets, 6, async (pr) => {
    try {
      const [files, reviews] = await Promise.all([
        ghApiJson(`repos/${repoSlug}/pulls/${pr.number}/files?per_page=100`),
        ghApiJson(`repos/${repoSlug}/pulls/${pr.number}/reviews?per_page=50`),
      ]);
      detailsMap[pr.number] = {
        files: Array.isArray(files) ? files : [],
        reviews: Array.isArray(reviews) ? reviews : [],
      };
    } catch {
      detailsMap[pr.number] = { files: [], reviews: [] };
    }
  });

  return analyzePrDataset(repoMeta, prs, detailsMap, {
    assumptions: DEFAULT_COST_ASSUMPTIONS,
    sourceMode: 'benchmark',
  });
}

async function main() {
  const args = process.argv.slice(2);
  let prLimit = 100;
  let detailLimit = 25;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--prs') prLimit = Number(args[++i]) || 100;
    else if (args[i] === '--detail') detailLimit = Number(args[++i]) || 25;
  }

  const reports = [];
  for (const repo of DEFAULT_REPOS) {
    try {
      const report = await collectRepo(repo, { prLimit, detailLimit });
      reports.push(report);
      console.log(
        `${report.repo} (${report.stars.toLocaleString('en-US')} stars) | PRs=${report.sample.total_prs_fetched} | ` +
        `AI/Bot=${report.agent_footprint.agent_share_pct}% | Reverts=${report.forensics.explicit_reverts} | ` +
        `Hunk48h=${report.forensics.exact_hunk_overlap_pairs_48h} | Zombie=${report.forensics.zombie_green_pct}% | ` +
        `Slop=${report.burn.slop_index}/100 (${report.burn.grade}) | Burn=$${report.burn.total_monthly_burn_usd}/mo`
      );
    } catch (err) {
      console.error(`[PRBurn] FAILED ${repo}: ${err.message}`);
    }
  }

  // Sort by Slop Index descending, then monthly burn descending
  reports.sort((a, b) => b.burn.slop_index - a.burn.slop_index || b.burn.total_monthly_burn_usd - a.burn.total_monthly_burn_usd);

  const generatedAtUtc = new Date().toISOString();
  const aggregate = {
    repos_benchmarked: reports.length,
    total_prs_analyzed: reports.reduce((acc, r) => acc + r.sample.total_prs_fetched, 0),
    total_detailed_diffs: reports.reduce((acc, r) => acc + r.sample.detailed_prs_with_diffs, 0),
    total_agent_or_bot_prs: reports.reduce((acc, r) => acc + r.agent_footprint.agent_or_bot_prs, 0),
    total_closed_unmerged: reports.reduce((acc, r) => acc + r.sample.closed_unmerged_in_sample, 0),
    total_explicit_reverts: reports.reduce((acc, r) => acc + r.forensics.explicit_reverts, 0),
    total_hunk_oscillations_48h: reports.reduce((acc, r) => acc + r.forensics.exact_hunk_overlap_pairs_48h, 0),
    total_zombie_green_merges: reports.reduce((acc, r) => acc + r.forensics.zombie_green_unreviewed_merged, 0),
    total_zombie_sample: reports.reduce((acc, r) => acc + r.forensics.zombie_green_sample_size, 0),
    aggregate_monthly_burn_usd: reports.reduce((acc, r) => acc + r.burn.total_monthly_burn_usd, 0),
    avg_slop_index: reports.length > 0
      ? Math.round(reports.reduce((acc, r) => acc + r.burn.slop_index, 0) / reports.length)
      : 0,
  };

  const payload = {
    schema_version: '1.0.0',
    analyzer_version: ANALYZER_VERSION,
    generated_at_utc: generatedAtUtc,
    methodology: {
      prs_per_repo_target: prLimit,
      detailed_diffs_per_repo_target: detailLimit,
      hunk_overlap_window_hours: 48,
      hunk_proximity_lines: 5,
      dep_mirror_bots_excluded: true,
      noise_lockfiles_excluded: true,
      zombie_green_definition: 'Merged PR with 0 non-author human APPROVED reviews (excluding dependency/mirror bots)',
      default_cost_assumptions: DEFAULT_COST_ASSUMPTIONS,
    },
    aggregate,
    repos: reports,
  };

  const outJsonPath = path.join(PROJECT_ROOT, 'public', 'benchmarks.json');
  fs.mkdirSync(path.dirname(outJsonPath), { recursive: true });
  fs.writeFileSync(outJsonPath, JSON.stringify(payload, null, 2) + '\n', 'utf8');

  // Also emit edge-safe metadata module for Cloudflare Pages Function `functions/api/health.js`
  const metaModulePath = path.join(PROJECT_ROOT, 'functions', '_meta.js');
  fs.mkdirSync(path.dirname(metaModulePath), { recursive: true });
  const metaSource = `// Auto-generated by scripts/collect_benchmarks.mjs — edge-safe metadata
export const BENCHMARK_META = Object.freeze({
  app: 'prburn',
  version: '1.0.0',
  benchmark_repos: ${aggregate.repos_benchmarked},
  total_prs_analyzed: ${aggregate.total_prs_analyzed},
  generated_at_utc: ${JSON.stringify(generatedAtUtc)},
});
`;
  fs.writeFileSync(metaModulePath, metaSource, 'utf8');

  console.error(`[PRBurn] Wrote ${outJsonPath} (${aggregate.repos_benchmarked} repos, ${aggregate.total_prs_analyzed} PRs)`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
