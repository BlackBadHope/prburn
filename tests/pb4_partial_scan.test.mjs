import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { fetchGitHubRepoForensics, parseOfflinePayload } from '../public/analyzer.js';
import { generateMarkdownReport } from '../public/guardrails.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

function makePullList(count) {
  return Array.from({ length: count }, (_, i) => ({
    number: i + 1,
    title: `feat: change ${i + 1}`,
    state: 'closed',
    merged_at: `2026-12-${String(10 + i).padStart(2, '0')}T10:00:00Z`,
    created_at: `2026-12-${String(10 + i).padStart(2, '0')}T08:00:00Z`,
    user: { login: `dev${i}`, type: 'User' },
  }));
}

test('PB4: HTTP 403 rate limit mid-scan marks report partial/incomplete with exact fetched/failed/skipped counts and Markdown warning', async () => {
  const prs = makePullList(6);
  const fakeFetch = async (url) => {
    const okH = { 'x-ratelimit-remaining': '15', 'x-ratelimit-limit': '60' };
    if (url.endsWith('/repos/acme/rl403')) return new Response(JSON.stringify({ full_name: 'acme/rl403' }), { status: 200, headers: okH });
    if (url.includes('/pulls?state=closed')) return new Response(JSON.stringify(prs), { status: 200, headers: okH });
    if (url.includes('/pulls/1/')) {
      return new Response(JSON.stringify(url.includes('/files') ? [{ filename: 'src/a.js', patch: '@@ -1,1 +1,2 @@' }] : []), { status: 200, headers: okH });
    }
    return new Response(JSON.stringify({ message: 'API rate limit exceeded' }), {
      status: 403,
      headers: { 'x-ratelimit-remaining': '0', 'x-ratelimit-limit': '60', 'x-ratelimit-reset': String(Math.floor(Date.now() / 1000) + 600) },
    });
  };

  const report = await fetchGitHubRepoForensics('acme/rl403', { fetchImpl: fakeFetch, detailLimit: 6 });
  const sc = report.scan_completeness;
  assert.ok(sc, 'Expected report.scan_completeness');
  assert.equal(sc.status, 'partial');
  assert.equal(sc.partial, true);
  assert.equal(sc.incomplete, true);
  assert.equal(sc.rate_limited, true);
  assert.equal(sc.requested_detail_prs, 6);
  assert.equal(sc.fetched_detail_prs + sc.failed_detail_prs + sc.skipped_detail_prs, 6);
  assert.ok(sc.failed_detail_prs >= 1, `Expected >=1 failed PR, got ${sc.failed_detail_prs}`);
  assert.ok(sc.failed_detail_prs + sc.skipped_detail_prs >= 5);
  assert.ok(sc.failure_reasons.includes('HTTP_403_RATE_LIMIT'), `Expected HTTP_403_RATE_LIMIT in ${JSON.stringify(sc.failure_reasons)}`);
  assert.match(String(sc.warning || ''), /partial|incomplete/i);

  const md = generateMarkdownReport(report);
  assert.match(md, /Partial \/ Incomplete Scan/i);
  assert.match(md, new RegExp(`${sc.fetched_detail_prs}/${sc.requested_detail_prs}`));
});

test('PB4: HTTP 429 secondary rate limit mid-scan marks report partial/incomplete with HTTP_429_RATE_LIMIT reason', async () => {
  const prs = makePullList(5);
  const fakeFetch = async (url) => {
    const okH = { 'x-ratelimit-remaining': '4000', 'x-ratelimit-limit': '5000' };
    if (url.endsWith('/repos/acme/rl429')) return new Response(JSON.stringify({ full_name: 'acme/rl429' }), { status: 200, headers: okH });
    if (url.includes('/pulls?state=closed')) return new Response(JSON.stringify(prs), { status: 200, headers: okH });
    if (url.includes('/pulls/1/') || url.includes('/pulls/2/')) {
      return new Response(JSON.stringify(url.includes('/files') ? [{ filename: 'src/b.js', patch: '@@ -1,1 +1,2 @@' }] : []), { status: 200, headers: okH });
    }
    return new Response(JSON.stringify({ message: 'You have exceeded a secondary rate limit' }), {
      status: 429,
      headers: { 'x-ratelimit-remaining': '3995', 'x-ratelimit-limit': '5000' },
    });
  };

  const report = await fetchGitHubRepoForensics('acme/rl429', { fetchImpl: fakeFetch, detailLimit: 5 });
  const sc = report.scan_completeness;
  assert.ok(sc);
  assert.equal(sc.status, 'partial');
  assert.equal(sc.partial, true);
  assert.equal(sc.incomplete, true);
  assert.equal(sc.rate_limited, true);
  assert.equal(sc.requested_detail_prs, 5);
  assert.equal(sc.fetched_detail_prs + sc.failed_detail_prs + sc.skipped_detail_prs, 5);
  assert.ok(sc.failed_detail_prs >= 1);
  assert.ok(sc.failure_reasons.includes('HTTP_429_RATE_LIMIT'), `Expected HTTP_429_RATE_LIMIT in ${JSON.stringify(sc.failure_reasons)}`);
});

test('PB4: HTTP 500 and network errors mid-scan mark report partial/incomplete with exact failed count', async () => {
  const prs = makePullList(4);
  const fakeFetch = async (url) => {
    const okH = { 'x-ratelimit-remaining': '4900', 'x-ratelimit-limit': '5000' };
    if (url.endsWith('/repos/acme/err500')) return new Response(JSON.stringify({ full_name: 'acme/err500' }), { status: 200, headers: okH });
    if (url.includes('/pulls?state=closed')) return new Response(JSON.stringify(prs), { status: 200, headers: okH });
    if (url.includes('/pulls/2/')) {
      return new Response(JSON.stringify({ message: 'Internal Server Error' }), { status: 500, headers: okH });
    }
    if (url.includes('/pulls/3/')) {
      throw new TypeError('fetch failed: ECONNRESET');
    }
    return new Response(JSON.stringify(url.includes('/files') ? [{ filename: 'src/c.js', patch: '@@ -1,1 +1,2 @@' }] : []), { status: 200, headers: okH });
  };

  const report = await fetchGitHubRepoForensics('acme/err500', { fetchImpl: fakeFetch, detailLimit: 4 });
  const sc = report.scan_completeness;
  assert.ok(sc);
  assert.equal(sc.status, 'partial');
  assert.equal(sc.partial, true);
  assert.equal(sc.incomplete, true);
  assert.equal(sc.requested_detail_prs, 4);
  assert.equal(sc.fetched_detail_prs, 2);
  assert.equal(sc.failed_detail_prs, 2);
  assert.equal(sc.skipped_detail_prs, 0);
  assert.ok(sc.failure_reasons.includes('HTTP_500'), `Expected HTTP_500 in ${JSON.stringify(sc.failure_reasons)}`);
  assert.ok(sc.failure_reasons.includes('NETWORK_ERROR'), `Expected NETWORK_ERROR in ${JSON.stringify(sc.failure_reasons)}`);
});

test('PB4: partial pagination (rate-limit reserve stop or maxPages truncation) marks report partial/incomplete', async () => {
  const prs = makePullList(2);
  const fakeFetch = async (url) => {
    const okH = { 'x-ratelimit-remaining': '4900', 'x-ratelimit-limit': '5000' };
    if (url.endsWith('/repos/acme/trunc')) return new Response(JSON.stringify({ full_name: 'acme/trunc' }), { status: 200, headers: okH });
    if (url.includes('/pulls?state=closed')) return new Response(JSON.stringify(prs), { status: 200, headers: okH });
    if (url.includes('/pulls/1/files')) {
      // Return full 100-item pages for all 3 pages -> pagination truncated at maxPages=3
      const batch = Array.from({ length: 100 }, (_, i) => ({ filename: `src/f_${i}.js`, patch: '@@ -1,1 +1,2 @@' }));
      return new Response(JSON.stringify(batch), { status: 200, headers: okH });
    }
    if (url.includes('/pulls/2/files')) {
      return new Response(JSON.stringify([{ filename: 'src/ok.js', patch: '@@ -1,1 +1,2 @@' }]), { status: 200, headers: okH });
    }
    return new Response('[]', { status: 200, headers: okH });
  };

  const report = await fetchGitHubRepoForensics('acme/trunc', { fetchImpl: fakeFetch, detailLimit: 2 });
  const sc = report.scan_completeness;
  assert.ok(sc);
  assert.equal(sc.status, 'partial');
  assert.equal(sc.partial, true);
  assert.equal(sc.incomplete, true);
  assert.equal(sc.truncated_pagination_prs, 1);
  assert.ok(sc.failure_reasons.includes('PAGINATION_TRUNCATED'));

  // Low remaining quota on initial pulls response causes all detail PRs to be skipped explicitly
  const reserveFetch = async (url) => {
    const lowH = { 'x-ratelimit-remaining': '2', 'x-ratelimit-limit': '60' };
    if (url.endsWith('/repos/acme/lowrem')) return new Response(JSON.stringify({ full_name: 'acme/lowrem' }), { status: 200, headers: lowH });
    if (url.includes('/pulls?state=closed')) return new Response(JSON.stringify(prs), { status: 200, headers: lowH });
    throw new Error('Should not fetch detail PRs when remaining <= 2');
  };
  const reserveRep = await fetchGitHubRepoForensics('acme/lowrem', { fetchImpl: reserveFetch, detailLimit: 2 });
  assert.equal(reserveRep.scan_completeness.partial, true);
  assert.equal(reserveRep.scan_completeness.rate_limited, true);
  assert.equal(reserveRep.scan_completeness.fetched_detail_prs, 0);
  assert.equal(reserveRep.scan_completeness.skipped_detail_prs, 2);
  assert.ok(reserveRep.scan_completeness.failure_reasons.includes('RATE_LIMIT_RESERVE'));
});

test('PB4: complete scan marks status=complete and partial=false, and offline sanitization preserves scan_completeness', async () => {
  const prs = makePullList(2);
  const fakeFetch = async (url) => {
    const okH = { 'x-ratelimit-remaining': '4900', 'x-ratelimit-limit': '5000' };
    if (url.endsWith('/repos/acme/full')) return new Response(JSON.stringify({ full_name: 'acme/full' }), { status: 200, headers: okH });
    if (url.includes('/pulls?state=closed')) return new Response(JSON.stringify(prs), { status: 200, headers: okH });
    if (url.includes('/files')) return new Response(JSON.stringify([{ filename: 'src/ok.js', patch: '@@ -1,1 +1,2 @@' }]), { status: 200, headers: okH });
    return new Response('[]', { status: 200, headers: okH });
  };
  const report = await fetchGitHubRepoForensics('acme/full', { fetchImpl: fakeFetch, detailLimit: 2 });
  assert.equal(report.scan_completeness.status, 'complete');
  assert.equal(report.scan_completeness.partial, false);
  assert.equal(report.scan_completeness.incomplete, false);
  assert.equal(report.scan_completeness.fetched_detail_prs, 2);
  assert.equal(report.scan_completeness.failed_detail_prs, 0);
  assert.equal(report.scan_completeness.skipped_detail_prs, 0);
  assert.equal(report.scan_completeness.warning, null);

  // Offline round-trip preserves partial flag safely
  const roundTripped = parseOfflinePayload(
    JSON.stringify({
      ...report,
      scan_completeness: {
        status: 'partial',
        partial: true,
        incomplete: true,
        requested_detail_prs: 10,
        fetched_detail_prs: 4,
        failed_detail_prs: 2,
        skipped_detail_prs: 4,
        truncated_pagination_prs: 0,
        rate_limited: true,
        failure_reasons: ['HTTP_403_RATE_LIMIT'],
        warning: 'Partial scan: 4/10 fetched',
      },
    })
  );
  assert.equal(roundTripped.scan_completeness.partial, true);
  assert.equal(roundTripped.scan_completeness.fetched_detail_prs, 4);
  assert.equal(roundTripped.scan_completeness.failed_detail_prs, 2);
  assert.equal(roundTripped.scan_completeness.skipped_detail_prs, 4);

  // UI contains partial-scan warning container
  const html = fs.readFileSync(path.join(ROOT, 'public/index.html'), 'utf8');
  const appJs = fs.readFileSync(path.join(ROOT, 'public/app.js'), 'utf8');
  assert.match(html, /id="xray-partial-warning"/);
  assert.match(appJs, /getElementById\('xray-partial-warning'\)/);
});
