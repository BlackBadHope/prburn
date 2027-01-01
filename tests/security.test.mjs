import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { onRequestGet as healthGet, onRequestHead as healthHead } from '../functions/api/health.js';
import { onRequestGet as badgeGet, onRequestHead as badgeHead } from '../functions/api/badge.js';
import { onRequestGet as shareGet, onRequestHead as shareHead } from '../functions/api/share.js';
import { onRequest as middlewareOnRequest } from '../functions/_middleware.js';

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
  assert.match(headersText, /form-action 'self'/);
  assert.match(headersText, /upgrade-insecure-requests/);
  assert.match(headersText, /X-Content-Type-Options: nosniff/);
  assert.match(headersText, /Referrer-Policy: no-referrer/);
  assert.match(headersText, /Strict-Transport-Security: max-age=63072000; includeSubDomains; preload/);
});

test('public/offers.json is 100% free open source with zero Creem, Agensi, subscription, or paid checkout URLs', () => {
  const offers = JSON.parse(fs.readFileSync(path.join(PUBLIC_DIR, 'offers.json'), 'utf8'));
  const raw = JSON.stringify(offers);
  assert.equal(/agensi\.io/i.test(raw), false, 'Broken Agensi URL must not appear in offers.json');
  assert.equal(/creem\.io/i.test(raw), false, 'Retired Creem URL must not appear in offers.json');
  assert.equal(/\/activate\b/i.test(raw), false, 'Retired /activate URL must not appear in offers.json');
  assert.equal(/\bsubscription\b|\bsubscribe\b/i.test(raw), false, 'Subscription wording must not appear in offers.json');
  assert.ok(Array.isArray(offers.tiers) && offers.tiers.length === 4, 'Expected 4 balanced OSS/contact cards');
  for (const tier of offers.tiers) {
    assert.equal(tier.price_usd, undefined, `Tier ${tier.id} must not declare a paid price_usd`);
    assert.equal(/\$\d/.test(String(tier.price_display || '')), false, `Tier ${tier.id} must not display a dollar price`);
    if (tier.external) {
      assert.match(
        tier.cta_url,
        /^(?:https:\/\/[^\s]+|mailto:[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})$/,
        `Tier ${tier.id} external cta_url must pass app.js isSafeExternalUrl()`
      );
    }
  }
});

test('public/benchmarks.json contains real, schema-valid empirical PR data across >=6 flagship repos', () => {
  const benchPath = path.join(PUBLIC_DIR, 'benchmarks.json');
  assert.equal(fs.existsSync(benchPath), true, 'benchmarks.json must be generated before tests pass');
  const data = JSON.parse(fs.readFileSync(benchPath, 'utf8'));

  assert.equal(data.schema_version, '1.1.0');
  assert.match(data.generated_at_utc, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/);
  assert.ok(Array.isArray(data.repos) && data.repos.length >= 6, 'Expected at least 6 benchmarked repos');
  assert.ok(data.aggregate.total_prs_analyzed >= 300, 'Expected >= 300 real PRs analyzed');

  for (const r of data.repos) {
    assert.match(r.repo, /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/);
    assert.ok(r.stars > 1000, `Expected flagship repo stars > 1000 for ${r.repo}`);
    assert.ok(r.sample.total_prs_fetched >= 20, `Expected >=20 PRs for ${r.repo}`);
    assert.ok(r.burn.slop_index === null || (r.burn.slop_index >= 0 && r.burn.slop_index <= 100));
    assert.ok(r.burn.monthly_scale_factor <= 4.29, `Sub-7d extrapolation must be capped for ${r.repo}`);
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
    request: new Request('https://evil-proxy.invalid/api/share?repo=cline/cline&slop=61&burn=3400'),
    env: {},
  });
  assert.equal(shareJsonRes.status, 200);
  const shareBody = await shareJsonRes.json();
  assert.equal(shareBody.ok, true);
  assert.equal(shareBody.provenance, 'self_reported_stateless');
  assert.equal(shareBody.grade, 'D');
  assert.equal(shareBody.deep_link, 'https://prburn.pages.dev/?repo=cline/cline');
  assert.match(shareBody.badge_markdown, /!\[PRBurn cline\/cline\]\(https:\/\/prburn\.pages\.dev\/api\/badge/);
  assert.equal(shareBody.badge_markdown.includes('evil-proxy.invalid'), false, 'Share endpoint must not reflect untrusted Host');

  // Unscored repo slop=na must render neutral gray N/A SVG & JSON (never green Grade A)
  const naBadgeRes = await badgeGet({
    request: new Request('https://prburn.pages.dev/api/badge?repo=openai/codex&slop=na&burn=0'),
  });
  assert.equal(naBadgeRes.status, 200);
  const naSvg = await naBadgeRes.text();
  assert.match(naSvg, /Slop N\/A · Unscored/);
  assert.match(naSvg, /fill="#4C525C"/);

  const naShareRes = await shareGet({
    request: new Request('https://prburn.pages.dev/api/share?repo=openai/codex&slop=na&burn=0'),
    env: {},
  });
  assert.equal(naShareRes.status, 200);
  const naShareBody = await naShareRes.json();
  assert.equal(naShareBody.slop_index, null);
  assert.equal(naShareBody.grade, 'N/A');
  assert.match(naShareBody.badge_path, /slop=na&burn=0/);

  // HEAD handlers must return 200 with empty body and security headers on all /api/* routes
  for (const [fn, req] of [
    [healthHead, new Request('https://prburn.pages.dev/api/health', { method: 'HEAD' })],
    [badgeHead, new Request('https://prburn.pages.dev/api/badge?repo=openai/codex&slop=na&burn=0', { method: 'HEAD' })],
    [shareHead, new Request('https://prburn.pages.dev/api/share?repo=cline/cline&slop=40&burn=350', { method: 'HEAD' })],
  ]) {
    const hRes = await fn({ request: req, env: {} });
    assert.equal(hRes.status, 200);
    assert.equal(await hRes.text(), '');
    assert.equal(hRes.headers.get('x-content-type-options'), 'nosniff');
  }

  // Middleware must reject non-GET/HEAD on /api/* with 405 and enforce security headers on GET
  const postRes = await middlewareOnRequest({
    request: new Request('https://prburn.pages.dev/api/health', { method: 'POST' }),
    next: async () => new Response('should-not-run'),
  });
  assert.equal(postRes.status, 405);
  assert.equal(postRes.headers.get('allow'), 'GET, HEAD');
  assert.equal(postRes.headers.get('x-frame-options'), 'DENY');

  const getWrapped = await middlewareOnRequest({
    request: new Request('https://prburn.pages.dev/api/health', { method: 'GET' }),
    next: async () => new Response('{"ok":true}', { status: 200 }),
  });
  assert.equal(getWrapped.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(getWrapped.headers.get('referrer-policy'), 'no-referrer');
  assert.equal(getWrapped.headers.get('x-frame-options'), 'DENY');

  // Scientific notation / whitespace smuggling must be rejected by strict decimal regex
  for (const smuggled of [
    'https://prburn.pages.dev/api/badge?repo=openai/codex&slop=1e1&burn=100',
    'https://prburn.pages.dev/api/badge?repo=openai/codex&slop=+50&burn=100',
    'https://prburn.pages.dev/api/badge?repo=openai/codex&slop=%2020%20&burn=100',
    'https://prburn.pages.dev/api/badge?repo=openai/codex&slop=20&burn=1e3',
  ]) {
    const r = await badgeGet({ request: new Request(smuggled) });
    assert.equal(r.status, 400, `Expected 400 for smuggled numeric query: ${smuggled}`);
  }

  // Long valid repo name must render cleanly truncated inside SVG without exceeding 16 KB
  const longSlug = `${'x'.repeat(60)}/${'y'.repeat(60)}`;
  const longRes = await badgeGet({
    request: new Request(`https://prburn.pages.dev/api/badge?repo=${encodeURIComponent(longSlug)}&slop=33&burn=1200`),
  });
  assert.equal(longRes.status, 200);
  const longSvg = await longRes.text();
  assert.match(longSvg, /…<\/text>/);
  assert.match(longSvg, new RegExp(`<title>PRBurn \\(self-reported\\) · ${longSlug}:`));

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
    /[A-Za-z]:\\(?:work|projects)\\/i,
    /\/home\/[a-z0-9_-]+\//i,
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

