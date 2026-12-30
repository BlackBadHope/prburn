#!/usr/bin/env node
/**
 * Real Playwright Chromium E2E test for PRBurn.
 *
 * Verifies:
 *   1. Production strict CSP parsed from public/_headers is enforced without violations
 *   2. Zero console.error, zero pageerror, zero securitypolicyviolation
 *   3. Zero innerHTML / outerHTML / insertAdjacentHTML / eval in public/
 *   4. Benchmark leaderboard loads, offline demo-scan runs, live-scan (including partial scan)
 *      runs in-browser, sliders recalculate burn estimates live, and SVG/Markdown guardrails
 *      visibly display self-reported & estimate assumptions.
 */

import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

import { onRequest as apiMiddleware } from '../functions/_middleware.js';
import { onRequestGet as badgeGet, onRequestHead as badgeHead } from '../functions/api/badge.js';
import { onRequestGet as healthGet, onRequestHead as healthHead } from '../functions/api/health.js';
import { onRequestGet as shareGet, onRequestHead as shareHead } from '../functions/api/share.js';

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const PUBLIC_DIR = path.join(ROOT, 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml; charset=utf-8',
  '.png': 'image/png',
};

function assertZeroInnerHtml() {
  const files = fs.readdirSync(PUBLIC_DIR).filter((f) => /\.(js|mjs|html)$/.test(f));
  const banned = [/\.\s*innerHTML\b/, /\.\s*outerHTML\b/, /\binsertAdjacentHTML\s*\(/, /\beval\s*\(/];
  for (const name of files) {
    const text = fs.readFileSync(path.join(PUBLIC_DIR, name), 'utf8');
    for (const re of banned) {
      assert.equal(re.test(text), false, `Forbidden DOM/eval pattern ${re} in public/${name}`);
    }
  }
}

function readLocalCspHeader() {
  const raw = fs.readFileSync(path.join(PUBLIC_DIR, '_headers'), 'utf8');
  const m = raw.match(/^\s*Content-Security-Policy:\s*(.+)$/m);
  assert.ok(m, 'public/_headers must define Content-Security-Policy');
  // Strip only upgrade-insecure-requests for http://127.0.0.1 local test loopback
  return m[1]
    .trim()
    .replace(/;\s*upgrade-insecure-requests\b/i, '')
    .trim();
}

async function handleApiRequest(req, res, port) {
  const url = `http://127.0.0.1:${port}${req.url}`;
  const webReq = new Request(url, { method: req.method });
  const pathname = new URL(url).pathname;

  const dispatch = async () => {
    const isHead = req.method === 'HEAD';
    if (pathname === '/api/health') return (isHead ? healthHead : healthGet)({ request: webReq, env: {} });
    if (pathname === '/api/badge') return (isHead ? badgeHead : badgeGet)({ request: webReq, env: {} });
    if (pathname === '/api/share') return (isHead ? shareHead : shareGet)({ request: webReq, env: {} });
    return new Response(JSON.stringify({ ok: false, error: 'NOT_FOUND' }), {
      status: 404,
      headers: { 'Content-Type': 'application/json; charset=utf-8' },
    });
  };

  const webRes = await apiMiddleware({ request: webReq, next: dispatch });
  const headers = {};
  for (const [k, v] of webRes.headers.entries()) headers[k] = v;
  res.writeHead(webRes.status, headers);
  if (req.method === 'HEAD') {
    res.end();
  } else {
    const buf = Buffer.from(await webRes.arrayBuffer());
    res.end(buf);
  }
}

function startLocalServer(cspHeader) {
  return new Promise((resolve) => {
    const server = http.createServer(async (req, res) => {
      const parsed = new URL(req.url || '/', 'http://127.0.0.1');
      if (parsed.pathname.startsWith('/api/')) {
        await handleApiRequest(req, res, server.address().port);
        return;
      }

      const relPath = parsed.pathname === '/' ? 'index.html' : parsed.pathname.replace(/^\/+/, '');
      const safePath = path.normalize(path.join(PUBLIC_DIR, relPath));
      if (!safePath.startsWith(PUBLIC_DIR) || !fs.existsSync(safePath) || fs.statSync(safePath).isDirectory()) {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Not found');
        return;
      }

      const ext = path.extname(safePath).toLowerCase();
      res.writeHead(200, {
        'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
        'Content-Security-Policy': cspHeader,
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer',
      });
      res.end(fs.readFileSync(safePath));
    });

    server.listen(0, '127.0.0.1', () => {
      resolve({ server, port: server.address().port });
    });
  });
}

async function main() {
  assertZeroInnerHtml();
  const cspHeader = readLocalCspHeader();
  const { chromium } = require('playwright');
  const { server, port } = await startLocalServer(cspHeader);
  const baseUrl = `http://127.0.0.1:${port}`;

  const consoleErrors = [];
  const pageErrors = [];

  const browser = await chromium.launch({ headless: true });
  try {
    const context = await browser.newContext();
    const page = await context.newPage();

    page.on('console', (msg) => {
      if (msg.type() === 'error') {
        consoleErrors.push({
          text: msg.text(),
          url: msg.location()?.url || '',
        });
      }
    });
    page.on('pageerror', (err) => {
      pageErrors.push(String(err?.message || err));
    });
    await page.addInitScript(() => {
      window.__cspViolations = [];
      document.addEventListener('securitypolicyviolation', (ev) => {
        window.__cspViolations.push({
          violatedDirective: ev.violatedDirective,
          effectiveDirective: ev.effectiveDirective,
          blockedURI: ev.blockedURI,
        });
      });
    });

    // Intercept api.github.com deterministically for the in-browser live-scan E2E test
    await page.route('https://api.github.com/**', async (route) => {
      const u = route.request().url();
      const okHeaders = {
        'content-type': 'application/json',
        'access-control-allow-origin': '*',
        'access-control-expose-headers': 'x-ratelimit-remaining,x-ratelimit-limit,x-ratelimit-reset',
        'x-ratelimit-remaining': '25',
        'x-ratelimit-limit': '60',
      };
      if (u.endsWith('/repos/acme/demo-live-scan')) {
        await route.fulfill({
          status: 200,
          headers: okHeaders,
          body: JSON.stringify({
            full_name: 'acme/demo-live-scan',
            stargazers_count: 320,
            html_url: 'https://github.com/acme/demo-live-scan',
            default_branch: 'main',
          }),
        });
        return;
      }
      if (u.includes('/repos/acme/demo-live-scan/pulls?state=closed')) {
        await route.fulfill({
          status: 200,
          headers: okHeaders,
          body: JSON.stringify([
            {
              number: 101,
              title: 'feat: agent queue rewrite',
              state: 'closed',
              merged_at: '2026-12-26T10:00:00Z',
              created_at: '2026-12-26T08:00:00Z',
              user: { login: 'claude[bot]', type: 'Bot' },
              head: { ref: 'claude/queue' },
            },
            {
              number: 102,
              title: 'fix: retry queue panic',
              state: 'closed',
              merged_at: '2026-12-26T14:00:00Z',
              created_at: '2026-12-26T12:00:00Z',
              user: { login: 'devinsmith', type: 'User' },
              head: { ref: 'fix/retry-panic' },
            },
          ]),
        });
        return;
      }
      if (u.includes('/pulls/101/files')) {
        await route.fulfill({
          status: 200,
          headers: okHeaders,
          body: JSON.stringify([{ filename: 'src/queue.js', additions: 40, deletions: 10, patch: '@@ -1,5 +1,20 @@' }]),
        });
        return;
      }
      if (u.includes('/pulls/101/reviews')) {
        await route.fulfill({ status: 200, headers: okHeaders, body: '[]' });
        return;
      }
      if (u.includes('/pulls/102/')) {
        // Simulate mid-scan HTTP 403 rate limit to verify partial-scan warning in browser UI
        await route.fulfill({
          status: 403,
          headers: {
            ...okHeaders,
            'x-ratelimit-remaining': '0',
            'x-ratelimit-reset': String(Math.floor(Date.now() / 1000) + 1800),
          },
          body: JSON.stringify({ message: 'API rate limit exceeded' }),
        });
        return;
      }
      await route.fulfill({ status: 200, headers: okHeaders, body: '[]' });
    });

    await page.goto(baseUrl, { waitUntil: 'networkidle' });

    // 1. Verify benchmark leaderboard loaded cleanly
    const rowCount = await page.locator('#leaderboard-body tr').count();
    assert.ok(rowCount >= 6, `Expected >=6 benchmark rows, got ${rowCount}`);

    // 2. Demo offline scan via "Load Sample Offline Dump" button
    await page.click('#btn-load-sample-offline');
    await page.waitForFunction(
      () => document.getElementById('xray-repo-name')?.textContent === 'acme/sample-agent-service'
    );
    const offlineStatus = await page.locator('#offline-status').textContent();
    assert.match(offlineStatus || '', /Offline local analysis complete/i);
    const burnWarnVisible = await page.locator('#xray-burn-warning').isVisible();
    assert.equal(burnWarnVisible, true, 'Small sample offline demo must show extrapolation warning');
    const assumptionsText = await page.locator('#burn-assumptions-ledger').textContent();
    assert.match(assumptionsText || '', /\$0\.016\/min/);
    assert.match(assumptionsText || '', /14m/);
    assert.match(assumptionsText || '', /2\.2×/);

    // 3. Cost slider live recalculation
    await page.locator('#slider-ci-min').fill('30');
    await page.locator('#slider-ci-min').dispatchEvent('input');
    const updatedAssumptions = await page.locator('#burn-assumptions-ledger').textContent();
    assert.match(updatedAssumptions || '', /30m/);

    // Assert strictly zero console/page/CSP errors BEFORE the simulated mid-scan HTTP 403 step
    assert.deepEqual(consoleErrors, [], `Unexpected console.error messages before simulated-403 step: ${JSON.stringify(consoleErrors)}`);
    assert.deepEqual(pageErrors, [], `Unexpected uncaught pageerror messages before simulated-403 step: ${JSON.stringify(pageErrors)}`);

    // 4. Demo live scan via form submit (with mid-scan 403 -> partial warning)
    await page.fill('#repo-input', 'acme/demo-live-scan');
    await page.click('#btn-live-scan');
    await page.waitForFunction(
      () => document.getElementById('xray-repo-name')?.textContent === 'acme/demo-live-scan'
    );
    const partialVisible = await page.locator('#xray-partial-warning').isVisible();
    assert.equal(partialVisible, true, 'Partial live scan must display visible #xray-partial-warning');
    const partialText = await page.locator('#xray-partial-warning').textContent();
    assert.match(partialText || '', /Partial scan/i);
    assert.match(partialText || '', /1\/2/);

    // 5. Guardrail tabs: SVG badge preview + Markdown self-reported & partial warning
    await page.click('#tab-badge');
    const badgeLoaded = await page.locator('#badge-preview-img').evaluate((img) => img.complete && img.naturalWidth > 0);
    assert.equal(badgeLoaded, true, 'SVG badge preview image must render cleanly via blob URL under strict CSP');
    const badgeMd = await page.locator('#out-badge-md').textContent();
    assert.match(badgeMd || '', /self-reported/i);

    await page.click('#tab-markdown');
    const mdText = await page.locator('#out-markdown').textContent();
    assert.match(mdText || '', /self-reported/i);
    assert.match(mdText || '', /Estimate Assumptions/i);
    assert.match(mdText || '', /Partial \/ Incomplete Scan/i);

    // 6. Verify /api/badge SVG endpoint renders self-reported visibly
    const badgeRes = await fetch(`${baseUrl}/api/badge?repo=facebook/react&slop=100&burn=9999999`);
    assert.equal(badgeRes.status, 200);
    const badgeSvg = await badgeRes.text();
    assert.match(badgeSvg, /<text[^>]*>[^<]*self-reported[^<]*<\/text>/i);

    const cspViolations = await page.evaluate(() => window.__cspViolations || []);
    assert.deepEqual(cspViolations, [], `Unexpected CSP violations: ${JSON.stringify(cspViolations)}`);
    assert.deepEqual(pageErrors, [], `Unexpected uncaught pageerror messages: ${JSON.stringify(pageErrors)}`);

    const EXPECTED_403_TEXT_RE = /^Failed to load resource: the server responded with a status of 403\b/i;
    const EXPECTED_403_URL_RE = /^https:\/\/api\.github\.com\/repos\/acme\/demo-live-scan\/pulls\/102\/(files|reviews)(\?|$)/;
    const unexpectedConsoleErrors = consoleErrors.filter(
      (entry) => !(EXPECTED_403_TEXT_RE.test(entry.text) && EXPECTED_403_URL_RE.test(entry.url))
    );
    assert.deepEqual(
      unexpectedConsoleErrors,
      [],
      `Unexpected console.error messages: ${JSON.stringify(unexpectedConsoleErrors)}`
    );
    assert.ok(
      consoleErrors.length <= 2,
      `Expected at most 2 simulated HTTP 403 resource logs for /pulls/102/(files|reviews), got ${consoleErrors.length}: ${JSON.stringify(consoleErrors)}`
    );

    console.log('Playwright E2E passed: 0 unexpected console errors, 0 page errors, 0 CSP violations, demo offline + live partial scan verified.');
  } finally {
    await browser.close();
    server.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
