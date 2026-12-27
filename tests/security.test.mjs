import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { onRequestGet as healthGet } from '../functions/api/health.js';
import { onRequestGet as badgeGet } from '../functions/api/badge.js';
import { onRequestGet as shareGet } from '../functions/api/share.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const PUBLIC_DIR = path.join(ROOT, 'public');

test('static security audit: ZERO innerHTML, outerHTML, insertAdjacentHTML, document.write, eval, or inline handlers in public/', () => {
  const files = fs.readdirSync(PUBLIC_DIR).filter((f) => /\.(js|mjs|html)$/.test(f));
  assert.ok(files.length >= 4, 'Expected HTML and JS files in public/');

  const bannedJsPatterns = [
    /\.\s*innerHTML\b/,
    /\.\s*outerHTML\b/,
    /\binsertAdjacentHTML\s*\(/,
    /\bdocument\.write\s*\(/,
    /\beval\s*\(/,
    /\bnew\s+Function\s*\(/,
    /localStorage\./,
    /sessionStorage\./,
  ];

  const bannedHtmlPatterns = [
    /<script(?![^>]*\bsrc=)[^>]*>/i,
    /\son[a-z]+\s*=/i,
    /\sstyle\s*=/i,
    /<style[\s>]/i,
    /javascript:/i,
  ];

  for (const name of files) {
    const content = fs.readFileSync(path.join(PUBLIC_DIR, name), 'utf8');
    if (name.endsWith('.html')) {
      for (const re of bannedHtmlPatterns) {
        assert.equal(re.test(content), false, `Forbidden HTML pattern ${re} found in public/${name}`);
      }
    } else {
      for (const re of bannedJsPatterns) {
        assert.equal(re.test(content), false, `Forbidden JS pattern ${re} found in public/${name}`);
      }
    }
  }
});

test('public/_headers enforces strict CSP and security headers', () => {
  const headersText = fs.readFileSync(path.join(PUBLIC_DIR, '_headers'), 'utf8');
  assert.match(headersText, /default-src 'self'/);
  assert.match(headersText, /script-src 'self'/);
  assert.match(headersText, /style-src 'self'/);
  assert.match(headersText, /connect-src 'self' https:\/\/api\.github\.com/);
  assert.match(headersText, /img-src 'self' data: blob:/);
  assert.match(headersText, /object-src 'none'/);
  assert.match(headersText, /base-uri 'none'/);
  assert.match(headersText, /frame-ancestors 'none'/);
  assert.match(headersText, /X-Content-Type-Options: nosniff/);
  assert.match(headersText, /Referrer-Policy: no-referrer/);
  assert.match(headersText, /Strict-Transport-Security: max-age=63072000; includeSubDomains; preload/);
});

test('public/offers.json uses ONLY live-verified Creem checkout URLs and zero broken Agensi links', () => {
  const offers = JSON.parse(fs.readFileSync(path.join(PUBLIC_DIR, 'offers.json'), 'utf8'));
  const raw = JSON.stringify(offers);
  assert.equal(/agensi\.io/i.test(raw), false, 'Broken Agensi 404 URL must not appear in offers.json');
  assert.ok(raw.includes('https://www.creem.io/product/prod_5bmtq9jfGJRYYdafSPO0N3'));
  assert.ok(raw.includes('https://www.creem.io/product/prod_4Wxomxb6RNjMzwblxKPkNe'));
  assert.ok(raw.includes('https://www.creem.io/product/prod_22iLsWuuHUdHmTNwYABzs5'));

  const pro = offers.tiers.find((t) => t.product_id === 'prod_5bmtq9jfGJRYYdafSPO0N3');
  const team = offers.tiers.find((t) => t.product_id === 'prod_4Wxomxb6RNjMzwblxKPkNe');
  const audit = offers.tiers.find((t) => t.product_id === 'prod_22iLsWuuHUdHmTNwYABzs5');
  assert.equal(pro.price_usd, 49);
  assert.equal(team.price_usd, 249);
  assert.equal(audit.price_usd, 1500);
});

test('public/benchmarks.json contains real, schema-valid empirical PR data across >=6 flagship repos', () => {
  const benchPath = path.join(PUBLIC_DIR, 'benchmarks.json');
  assert.equal(fs.existsSync(benchPath), true, 'benchmarks.json must be generated before tests pass');
  const data = JSON.parse(fs.readFileSync(benchPath, 'utf8'));

  assert.equal(data.schema_version, '1.0.0');
  assert.match(data.generated_at_utc, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/);
  assert.ok(Array.isArray(data.repos) && data.repos.length >= 6, 'Expected at least 6 benchmarked repos');
  assert.ok(data.aggregate.total_prs_analyzed >= 300, 'Expected >= 300 real PRs analyzed');

  for (const r of data.repos) {
    assert.match(r.repo, /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/);
    assert.ok(r.stars > 1000, `Expected flagship repo stars > 1000 for ${r.repo}`);
    assert.ok(r.sample.total_prs_fetched >= 20, `Expected >=20 PRs for ${r.repo}`);
    assert.ok(r.burn.slop_index >= 0 && r.burn.slop_index <= 100);
    assert.ok(r.html_url.startsWith('https://github.com/'));
    for (const rev of r.forensics.revert_prs) {
      assert.ok(rev.url.startsWith('https://github.com/'), `Revert URL must be real GitHub URL: ${rev.url}`);
    }
  }
});

test('Cloudflare Function /api/health returns valid JSON telemetry without secrets', async () => {
  const res = await healthGet();
  assert.equal(res.status, 200);
  assert.match(res.headers.get('content-type') || '', /application\/json/);
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
  const body = await res.json();
  assert.equal(body.ok, true);
  assert.equal(body.app, 'prburn');
  assert.ok(body.benchmark_repos >= 6);
});

test('Cloudflare Function /api/badge and /api/share render safe SVG/JSON and reject SSRF, XSS, traversal, and oversized inputs', async () => {
  const okRes = await badgeGet({
    request: new Request('https://prburn.pages.dev/api/badge?repo=openai/codex&slop=43&burn=1240'),
  });
  assert.equal(okRes.status, 200);
  assert.match(okRes.headers.get('content-type') || '', /image\/svg\+xml/);
  assert.match(okRes.headers.get('content-security-policy') || '', /default-src 'none'/);
  const svg = await okRes.text();
  assert.ok(Buffer.byteLength(svg, 'utf8') <= 16 * 1024);
  assert.match(svg, /openai\/codex/);
  assert.match(svg, /Slop 43\/100 \(C\)/);
  assert.equal(svg.includes('<script'), false);

  const shareJsonRes = await shareGet({
    request: new Request('https://prburn.pages.dev/api/share?repo=cline/cline&slop=61&burn=3400'),
  });
  assert.equal(shareJsonRes.status, 200);
  const shareBody = await shareJsonRes.json();
  assert.equal(shareBody.ok, true);
  assert.equal(shareBody.grade, 'D');
  assert.match(shareBody.badge_markdown, /!\[PRBurn cline\/cline\]/);

  const hostileUrls = [
    // SSRF / arbitrary URL attempts
    'https://prburn.pages.dev/api/badge?repo=http://169.254.169.254/latest/meta-data&slop=10&burn=100',
    'https://prburn.pages.dev/api/badge?repo=https://evil.invalid/a/b&slop=10&burn=100',
    // Path traversal
    'https://prburn.pages.dev/api/badge?repo=../etc/passwd&slop=10&burn=100',
    'https://prburn.pages.dev/api/badge?repo=owner/..&slop=10&burn=100',
    // XSS payloads
    'https://prburn.pages.dev/api/badge?repo=owner/%3Cscript%3Ealert(1)%3C/script%3E&slop=10&burn=100',
    'https://prburn.pages.dev/api/badge?repo=a/b%22onload=%22alert(1)&slop=10&burn=100',
    // Numeric bounds violations
    'https://prburn.pages.dev/api/badge?repo=openai/codex&slop=-1&burn=100',
    'https://prburn.pages.dev/api/badge?repo=openai/codex&slop=101&burn=100',
    'https://prburn.pages.dev/api/badge?repo=openai/codex&slop=NaN&burn=100',
    'https://prburn.pages.dev/api/badge?repo=openai/codex&slop=50&burn=-5',
    'https://prburn.pages.dev/api/badge?repo=openai/codex&slop=50&burn=999999999',
    // Missing required params
    'https://prburn.pages.dev/api/badge?repo=openai/codex',
    // Oversized URL (> 2048 chars)
    `https://prburn.pages.dev/api/badge?repo=openai/codex&slop=20&burn=10&pad=${'A'.repeat(2500)}`,
  ];

  for (const badUrl of hostileUrls) {
    const res = await badgeGet({ request: new Request(badUrl) });
    assert.ok(res.status === 400 || res.status === 414, `Expected 400/414 for ${badUrl.slice(0, 90)}, got ${res.status}`);
    const errBody = await res.json();
    assert.equal(errBody.ok, false);
  }
});

test('DOM ID integrity: every literal getElementById in public/app.js exists in public/index.html', () => {
  const html = fs.readFileSync(path.join(PUBLIC_DIR, 'index.html'), 'utf8');
  const appJs = fs.readFileSync(path.join(PUBLIC_DIR, 'app.js'), 'utf8');
  const htmlIds = new Set([...html.matchAll(/\bid="([^"]+)"/g)].map((m) => m[1]));
  const referencedIds = new Set([...appJs.matchAll(/getElementById\(\s*'([^']+)'\s*\)/g)].map((m) => m[1]));

  assert.ok(referencedIds.size >= 30, 'Expected >=30 DOM bindings in public/app.js');
  for (const id of referencedIds) {
    assert.equal(htmlIds.has(id), true, `Missing id="${id}" in public/index.html`);
  }
});

test('public-safe hygiene: zero leaked tokens, private workstation paths, or internal host references in public/ and functions/', () => {
  const dirs = [PUBLIC_DIR, path.join(ROOT, 'functions')];
  const leakPatterns = [
    /gho_[A-Za-z0-9]{20,}/,
    /ghp_[A-Za-z0-9]{20,}/,
    /AKIA[0-9A-Z]{16}/,
    /[A-Za-z]:\\SubnetOPS/i,
    /C:\\Users\\/i,
    /127\.0\.0\.1:189/,
  ];

  function scanDir(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) scanDir(full);
      else if (/\.(js|mjs|html|css|json|svg)$/.test(entry.name)) {
        const text = fs.readFileSync(full, 'utf8');
        for (const re of leakPatterns) {
          assert.equal(re.test(text), false, `Potential leak pattern ${re} matched in ${full}`);
        }
      }
    }
  }

  for (const d of dirs) scanDir(d);
});

