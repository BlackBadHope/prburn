import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { analyzePrDataset, computeBurnEstimate } from '../public/analyzer.js';
import { generateMarkdownReport } from '../public/guardrails.js';
import { onRequestGet as shareGet } from '../functions/api/share.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

function makePrs(count, spanDays) {
  const endMs = Date.parse('2026-12-27T00:00:00Z');
  const startMs = endMs - spanDays * 24 * 3600 * 1000;
  return Array.from({ length: count }, (_, i) => {
    const frac = count <= 1 ? 0 : i / (count - 1);
    const ts = new Date(startMs + frac * (endMs - startMs)).toISOString();
    return {
      number: i + 1,
      title: i % 3 === 0 ? 'chore: abandoned draft' : 'feat: update module',
      state: 'closed',
      merged_at: i % 3 === 0 ? null : ts,
      created_at: ts,
      updated_at: ts,
      user: { login: `dev${i}`, type: 'User' },
    };
  });
}

test('PB3: small sample (<10 PRs) emits explicit small_sample, extrapolation_warning, estimate flag, and assumptions_summary', () => {
  const report = analyzePrDataset({ full_name: 'acme/small-n' }, makePrs(3, 19), {});
  assert.equal(report.burn.is_estimate, true);
  assert.equal(report.burn.sample_size_prs, 3);
  assert.equal(report.burn.small_sample, true);
  assert.equal(report.burn.low_confidence_extrapolation, true);
  assert.match(String(report.burn.extrapolation_warning || ''), /small sample|n=3/i);
  assert.match(String(report.burn.assumptions_summary || ''), /\$0\.016\/min/);
  assert.match(String(report.burn.assumptions_summary || ''), /14\s*min/);
  assert.match(String(report.burn.assumptions_summary || ''), /2\.2×/);
  assert.match(String(report.burn.assumptions_summary || ''), /n=3/);

  const md = generateMarkdownReport(report, { origin: 'https://prburn.pages.dev' });
  assert.match(md, /estimate/i);
  assert.match(md, /\$0\.016\/min/);
  assert.match(md, /14\s*min/);
  assert.match(md, /2\.2×/);
  assert.match(md, /n=3\b/);
  assert.match(md, /Extrapolation Warning/i);
});

test('PB3: short window (<7d) with >=10 PRs emits explicit extrapolation_warning in burn and Markdown', () => {
  const report = analyzePrDataset({ full_name: 'acme/short-span' }, makePrs(40, 1.5), {});
  assert.equal(report.burn.small_sample, false);
  assert.equal(report.burn.window_capped, true);
  assert.equal(report.burn.low_confidence_extrapolation, true);
  assert.match(String(report.burn.extrapolation_warning || ''), /short|1\.5d|<7d/i);

  const md = generateMarkdownReport(report, { origin: 'https://prburn.pages.dev' });
  assert.match(md, /Extrapolation Warning/i);
  assert.match(md, /n=40\b/);
});

test('PB3: custom cost assumptions (rate, CI minutes, reviewer rate, multiplier) propagate to burn summary and Markdown with combined small+short warning', () => {
  const customAssumptions = {
    ciCostPerMinUsd: 0.04,
    ciMinutesPerRun: 30,
    reviewerHourlyUsd: 180,
    revertMultiplier: 3.5,
  };
  const report = analyzePrDataset({ full_name: 'acme/custom-cost' }, makePrs(5, 2), {}, { assumptions: customAssumptions });
  assert.equal(report.burn.small_sample, true);
  assert.equal(report.burn.window_capped, true);
  assert.equal(report.burn.low_confidence_extrapolation, true);
  assert.match(String(report.burn.assumptions_summary || ''), /\$0\.040\/min/);
  assert.match(String(report.burn.assumptions_summary || ''), /30\s*min/);
  assert.match(String(report.burn.assumptions_summary || ''), /\$180\/hr/);
  assert.match(String(report.burn.assumptions_summary || ''), /3\.5×/);

  const md = generateMarkdownReport(report, { origin: 'https://prburn.pages.dev' });
  assert.match(md, /\$0\.040\/min/);
  assert.match(md, /30\s*min/);
  assert.match(md, /\$180\/hr/);
  assert.match(md, /3\.5×/);
  assert.match(md, /Extrapolation Warning/i);
});

test('PB3: healthy sample (>=10 PRs and >=7d window) shows assumptions and estimate label without false small-sample warning', () => {
  const report = analyzePrDataset({ full_name: 'acme/healthy' }, makePrs(25, 30), {});
  assert.equal(report.burn.is_estimate, true);
  assert.equal(report.burn.small_sample, false);
  assert.equal(report.burn.window_capped, false);
  assert.equal(report.burn.low_confidence_extrapolation, false);
  assert.equal(report.burn.extrapolation_warning, null);

  const md = generateMarkdownReport(report, { origin: 'https://prburn.pages.dev' });
  assert.match(md, /estimate/i);
  assert.match(md, /\$0\.016\/min/);
  assert.match(md, /14\s*min/);
  assert.match(md, /2\.2×/);
  assert.match(md, /n=25\b/);
  assert.equal(/Extrapolation Warning/i.test(md), false);
});

test('PB3: /api/share JSON and HTML include estimate assumptions and extrapolation warning for missing or small sample', async () => {
  // Default share (unverified sample size)
  const defRes = await shareGet({
    request: new Request('https://prburn.pages.dev/api/share?repo=acme/app&slop=45&burn=1200'),
    env: {},
  });
  assert.equal(defRes.status, 200);
  const defBody = await defRes.json();
  assert.equal(defBody.is_estimate, true);
  assert.match(String(defBody.assumptions_summary || ''), /\$0\.016\/min/);
  assert.match(String(defBody.assumptions_summary || ''), /14\s*min/);
  assert.match(String(defBody.assumptions_summary || ''), /2\.2×/);
  assert.match(String(defBody.extrapolation_warning || ''), /sample|estimate/i);

  // Explicit small sample n=4 in HTML share output
  const smallHtmlRes = await shareGet({
    request: new Request('https://prburn.pages.dev/api/share?repo=acme/app&slop=45&burn=1200&n=4&days=2&format=html'),
    env: {},
  });
  assert.equal(smallHtmlRes.status, 200);
  const html = await smallHtmlRes.text();
  assert.match(html, /\$0\.016\/min/);
  assert.match(html, /14\s*min/);
  assert.match(html, /2\.2×/);
  assert.match(html, /n=4/i);
  assert.match(html, /warning|low-confidence/i);

  // Invalid n or days must fail closed 400
  for (const bad of [
    'https://prburn.pages.dev/api/share?repo=acme/app&slop=45&burn=1200&n=-1',
    'https://prburn.pages.dev/api/share?repo=acme/app&slop=45&burn=1200&n=abc',
    'https://prburn.pages.dev/api/share?repo=acme/app&slop=45&burn=1200&days=0',
  ]) {
    const r = await shareGet({ request: new Request(bad), env: {} });
    assert.equal(r.status, 400, `Expected 400 for ${bad}`);
  }
});

test('PB3: UI exposes estimate label, assumptions ledger row, and small-sample extrapolation warning container', () => {
  const html = fs.readFileSync(path.join(ROOT, 'public/index.html'), 'utf8');
  const appJs = fs.readFileSync(path.join(ROOT, 'public/app.js'), 'utf8');
  assert.match(html, /id="burn-assumptions-ledger"/);
  assert.match(html, /id="xray-burn-warning"/);
  assert.match(html, /Bounded Monthly Burn \(Estimate\)/i);
  assert.match(appJs, /getElementById\('burn-assumptions-ledger'\)/);
  assert.match(appJs, /getElementById\('xray-burn-warning'\)/);
});
