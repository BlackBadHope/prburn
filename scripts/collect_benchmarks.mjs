#!/usr/bin/env node
/**
 * PRBurn — Fresh Empirical Benchmark Collector (Build-Time Only)
 * Uses authenticated `gh api` locally to collect 100% real, live-verified decided PR forensics
 * (`state=closed&sort=created&direction=desc`) across 8 active flagship AI-coding repositories,
 * analyzed through the exact same `public/analyzer.js` engine used in the browser.
 *
 * Usage:
 *   node scripts/collect_benchmarks.mjs [--prs 100] [--detail 25]
 */

import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  ANALYZER_VERSION,
  DEFAULT_COST_ASSUMPTIONS,
  MIN_EXTRAPOLATION_WINDOW_DAYS,
  analyzePrDataset,
  classifyAuthor,
  isCodingAgentClass,
} from '../public/analyzer.js';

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

const REVERT_RE = /(^revert\b|\brevert(?:s|ed|ing)?\s+["'#\(]|\brevert\s+pr\b|\brollback\b|\bback\s*out\b)/i;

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

async function ghApiPaginated(basePath, maxPages = 3) {
  const combined = [];
  for (let page = 1; page <= maxPages; page++) {
    const sep = basePath.includes('?') ? '&' : '?';
    const batch = await ghApiJson(`${basePath}${sep}per_page=100&page=${page}`);
    if (!Array.isArray(batch)) break;
    combined.push(...batch);
    if (batch.length < 100) break;
  }
  return combined;
}

async function collectRepo(repoSlug, { prLimit, detailLimit }) {
  console.error(`[PRBurn] Collecting ${repoSlug} (closed prs=${prLimit}, detail=${detailLimit})...`);
  const repoMeta = await ghApiJson(`repos/${repoSlug}`);
  const prs = await ghApiJson(
    `repos/${repoSlug}/pulls?state=closed&sort=created&direction=desc&per_page=${Math.min(100, prLimit)}`
  );

  // Exclude dependency/mirror bots (Dependabot, Renovate, Copybara, etc.) from detail diff budget
  const nonMirrorPrs = prs.filter((p) => classifyAuthor(p, repoSlug).kind !== 'dep_or_mirror_bot');

  // Prioritize merged PRs (coding-agent/revert first, then other merged PRs) for 48h hunk-thrash & Zombie-Green
  const prioritized = [
    ...nonMirrorPrs.filter(
      (p) => Boolean(p.merged_at) && (isCodingAgentClass(classifyAuthor(p, repoSlug).kind) || REVERT_RE.test(p.title || ''))
    ),
    ...nonMirrorPrs.filter((p) => Boolean(p.merged_at)),
    ...nonMirrorPrs.filter((p) => !p.merged_at),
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
        ghApiPaginated(`repos/${repoSlug}/pulls/${pr.number}/files`, 3),
        ghApiPaginated(`repos/${repoSlug}/pulls/${pr.number}/reviews`, 3),
      ]);
      detailsMap[pr.number] = { files, reviews };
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
      const zombieDisp =
        report.forensics.zombie_green_pct === null
          ? 'N/A(0)'
          : `${report.forensics.zombie_green_pct}%`;
      const slopDisp =
        report.burn.slop_index === null ? 'N/A' : `${report.burn.slop_index}/100 (${report.burn.grade})`;
      console.log(
        `${report.repo} (${report.stars.toLocaleString('en-US')} stars) | ` +
        `PRs=${report.sample.non_mirror_prs}/${report.sample.total_prs_fetched} (${report.sample.raw_window_days}d${report.burn.window_capped ? ' CAPPED' : ''}) | ` +
        `AI/Bot=${report.agent_footprint.agent_share_pct}% | Reverts=${report.forensics.explicit_reverts} | ` +
        `Hunk48h=${report.forensics.exact_hunk_overlap_pairs_48h} | Zombie=${zombieDisp} | ` +
        `Slop=${slopDisp} | Obs=$${report.burn.observed_sample_burn_usd} | BurnMo=$${report.burn.total_monthly_burn_usd}/mo`
      );
    } catch (err) {
      console.error(`[PRBurn] FAILED ${repo}: ${err.message}`);
    }
  }

  // Sort scored repos by Slop Index desc then monthly burn desc; N/A (mirror-only) repos at bottom
  reports.sort((a, b) => {
    const sa = a.burn.slop_index === null ? -1 : a.burn.slop_index;
    const sb = b.burn.slop_index === null ? -1 : b.burn.slop_index;
    return sb - sa || b.burn.total_monthly_burn_usd - a.burn.total_monthly_burn_usd;
  });

  const scoredReports = reports.filter((r) => r.burn.slop_index !== null);
  const generatedAtUtc = new Date().toISOString();
  const aggregate = {
    repos_benchmarked: reports.length,
    repos_scored: scoredReports.length,
    repos_with_capped_window: reports.filter((r) => r.burn.window_capped).length,
    total_prs_analyzed: reports.reduce((acc, r) => acc + r.sample.total_prs_fetched, 0),
    total_non_mirror_prs: reports.reduce((acc, r) => acc + r.sample.non_mirror_prs, 0),
    total_excluded_mirror_prs: reports.reduce((acc, r) => acc + r.sample.excluded_dep_mirror_prs, 0),
    total_detailed_diffs: reports.reduce((acc, r) => acc + r.sample.detailed_prs_with_diffs, 0),
    total_agent_or_bot_prs: reports.reduce((acc, r) => acc + r.agent_footprint.agent_or_bot_prs, 0),
    total_closed_unmerged: reports.reduce((acc, r) => acc + r.sample.closed_unmerged_in_sample, 0),
    total_explicit_reverts: reports.reduce((acc, r) => acc + r.forensics.explicit_reverts, 0),
    total_hunk_oscillations_48h: reports.reduce((acc, r) => acc + r.forensics.exact_hunk_overlap_pairs_48h, 0),
    total_zombie_green_merges: reports.reduce((acc, r) => acc + r.forensics.zombie_green_unreviewed_merged, 0),
    total_zombie_sample: reports.reduce((acc, r) => acc + r.forensics.zombie_green_sample_size, 0),
    aggregate_observed_sample_burn_usd: reports.reduce((acc, r) => acc + r.burn.observed_sample_burn_usd, 0),
    aggregate_monthly_burn_usd: reports.reduce((acc, r) => acc + r.burn.total_monthly_burn_usd, 0),
    avg_slop_index:
      scoredReports.length > 0
        ? Math.round(scoredReports.reduce((acc, r) => acc + r.burn.slop_index, 0) / scoredReports.length)
        : 0,
  };

  const payload = {
    schema_version: '1.1.0',
    analyzer_version: ANALYZER_VERSION,
    generated_at_utc: generatedAtUtc,
    methodology: {
      query_cohort: 'state=closed&sort=created&direction=desc',
      prs_per_repo_target: prLimit,
      detailed_diffs_per_repo_target: detailLimit,
      hunk_overlap_window_hours: 48,
      hunk_overlap_cohort: 'merged non-mirror PRs ordered by merged_at',
      hunk_proximity_lines: 5,
      dep_mirror_bots_excluded: true,
      noise_lockfiles_excluded: true,
      subsample_extrapolation: 'none (exact observed Set union of reverts and 48h hunk-churned PRs)',
      monthly_extrapolation_floor_days: MIN_EXTRAPOLATION_WINDOW_DAYS,
      zombie_green_definition:
        'Merged non-mirror PR whose latest decisive review state from every non-author human reviewer is not APPROVED',
      default_cost_assumptions: DEFAULT_COST_ASSUMPTIONS,
    },
    aggregate,
    repos: reports,
  };

  const outJsonPath = path.join(PROJECT_ROOT, 'public', 'benchmarks.json');
  fs.mkdirSync(path.dirname(outJsonPath), { recursive: true });
  fs.writeFileSync(outJsonPath, JSON.stringify(payload, null, 2) + '\n', 'utf8');

  const metaModulePath = path.join(PROJECT_ROOT, 'functions', '_meta.js');
  fs.mkdirSync(path.dirname(metaModulePath), { recursive: true });
  const metaSource = `// Auto-generated by scripts/collect_benchmarks.mjs — edge-safe metadata
export const BENCHMARK_META = Object.freeze({
  app: 'prburn',
  version: '${ANALYZER_VERSION}',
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
