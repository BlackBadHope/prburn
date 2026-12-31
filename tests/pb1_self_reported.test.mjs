import test from 'node:test';
import assert from 'node:assert/strict';
import { onRequestGet as badgeGet } from '../functions/api/badge.js';
import { onRequestGet as shareGet } from '../functions/api/share.js';
import { generateMarkdownReport, generateSvgBadge } from '../public/guardrails.js';

function extractVisibleSvgText(svg) {
  return [...String(svg).matchAll(/<text\b[^>]*>([\s\S]*?)<\/text>/gi)].map((m) => m[1]).join(' | ');
}

test('PB1: /api/badge visibly renders self-reported in SVG <text> for all valid params and resists suppression/adversarial params', async () => {
  const validCases = [
    {
      name: 'TZ extreme slop=100 burn=9999999',
      url: 'https://prburn.pages.dev/api/badge?repo=facebook/react&slop=100&burn=9999999',
      expectPattern: /Slop 100\/100 \(F\)/,
    },
    {
      name: 'zero slop=0 burn=0',
      url: 'https://prburn.pages.dev/api/badge?repo=facebook/react&slop=0&burn=0',
      expectPattern: /Slop 0\/100 \(A\)/,
    },
    {
      name: 'unscored slop=na',
      url: 'https://prburn.pages.dev/api/badge?repo=openai/codex&slop=na&burn=0',
      expectPattern: /Slop N\/A/,
    },
    {
      name: 'adversarial suppression params verified=1 & label=Official & self_reported=false',
      url: 'https://prburn.pages.dev/api/badge?repo=facebook/react&slop=12&burn=500&verified=1&official=true&label=Official&self_reported=false&badge=attested',
      expectPattern: /Slop 12\/100 \(A\)/,
      forbidPattern: /Official|attested/i,
    },
    {
      name: 'max boundary burn=10000000',
      url: 'https://prburn.pages.dev/api/badge?repo=acme/max-burn&slop=99&burn=10000000',
      expectPattern: /\$10\.0M\/mo/,
    },
    {
      name: 'extra XSS query param label=<script> ignored safely',
      url: 'https://prburn.pages.dev/api/badge?repo=facebook/react&slop=50&burn=100&label=%3Cscript%3Ealert(1)%3C/script%3E',
      expectPattern: /Slop 50\/100 \(D\)/,
      forbidPattern: /<script|alert\(1\)/i,
    },
    {
      name: 'long 101-char valid repo slug stays compact with visible self-reported',
      url: `https://prburn.pages.dev/api/badge?repo=${encodeURIComponent(`${'a'.repeat(50)}/${'b'.repeat(50)}`)}&slop=42&burn=1500`,
      expectPattern: /Slop 42\/100 \(C\)/,
    },
  ];

  for (const tc of validCases) {
    const res = await badgeGet({ request: new Request(tc.url) });
    assert.equal(res.status, 200, `${tc.name}: expected 200`);
    assert.match(res.headers.get('content-type') || '', /image\/svg\+xml/, `${tc.name}: expected image/svg+xml`);
    const svg = await res.text();
    assert.ok(Buffer.byteLength(svg, 'utf8') <= 16 * 1024, `${tc.name}: SVG exceeded 16 KB`);
    const visible = extractVisibleSvgText(svg);
    assert.match(visible, /self-reported/i, `${tc.name}: visible SVG <text> must display "self-reported", got: ${visible}`);
    assert.match(visible, tc.expectPattern, `${tc.name}: missing expected metric in visible SVG <text>: ${visible}`);
    if (tc.forbidPattern) {
      assert.equal(tc.forbidPattern.test(svg), false, `${tc.name}: forbidden pattern appeared in SVG`);
    }
  }

  // Missing params, XSS repo params, and over-limit burn must fail closed with 400
  const invalidUrls = [
    'https://prburn.pages.dev/api/badge?repo=facebook/react',
    'https://prburn.pages.dev/api/badge?slop=50&burn=100',
    'https://prburn.pages.dev/api/badge?repo=facebook/%3Cscript%3Ealert(1)%3C/script%3E&slop=50&burn=100',
    'https://prburn.pages.dev/api/badge?repo=facebook/react%22onload=%22alert(1)&slop=50&burn=100',
    'https://prburn.pages.dev/api/badge?repo=facebook/react&slop=50&burn=10000001',
  ];
  for (const badUrl of invalidUrls) {
    const res = await badgeGet({ request: new Request(badUrl) });
    assert.equal(res.status, 400, `Expected 400 for ${badUrl}`);
  }
});

test('PB1: local generateSvgBadge visibly renders self-reported in SVG <text> across all states and ignores suppression options', () => {
  const cases = [
    { report: { repo: 'facebook/react', burn: { slop_index: 100, total_monthly_burn_usd: 9999999 } }, opts: {} },
    { report: { repo: 'facebook/react', burn: { slop_index: 0, total_monthly_burn_usd: 0 } }, opts: {} },
    { report: { repo: 'openai/codex', burn: { slop_index: null, total_monthly_burn_usd: 0 } }, opts: {} },
    {
      report: { repo: 'facebook/react', burn: { slop_index: 25, total_monthly_burn_usd: 400 } },
      opts: { verified: true, label: 'Official', selfReported: false },
    },
  ];

  for (const { report, opts } of cases) {
    const svg = generateSvgBadge(report, opts);
    const visible = extractVisibleSvgText(svg);
    assert.match(visible, /self-reported/i, `Local SVG <text> must display "self-reported", got: ${visible}`);
    assert.equal(/Official/i.test(svg), false, 'Suppression options must never override self-reported');
  }
});

test('PB1: /api/share marks JSON metadata, format=svg, and format=html (OG + body) as self-reported and rejects invalid params', async () => {
  // 1. JSON metadata with adversarial suppression params
  const jsonRes = await shareGet({
    request: new Request(
      'https://prburn.pages.dev/api/share?repo=facebook/react&slop=100&burn=9999999&verified=1&label=Verified&self_reported=false'
    ),
    env: {},
  });
  assert.equal(jsonRes.status, 200);
  const body = await jsonRes.json();
  assert.equal(body.provenance, 'self_reported_stateless');
  assert.equal(body.self_reported, true);
  assert.match(String(body.disclaimer || ''), /self-reported/i);
  assert.match(String(body.badge_markdown || ''), /self-reported/i);
  assert.match(String(body.og_title || ''), /self-reported/i);
  assert.match(String(body.og_description || ''), /self-reported/i);
  assert.equal(/Verified/.test(JSON.stringify(body)), false);

  // 2. format=svg
  const svgRes = await shareGet({
    request: new Request(
      'https://prburn.pages.dev/api/share?repo=facebook/react&slop=100&burn=9999999&format=svg&verified=1&label=Official'
    ),
    env: {},
  });
  assert.equal(svgRes.status, 200);
  const svgVisible = extractVisibleSvgText(await svgRes.text());
  assert.match(svgVisible, /self-reported/i);
  assert.equal(/Official/i.test(svgVisible), false);

  // 3. format=html (OG meta tags + visible body + strict CSP) across scored, zero, and N/A cases
  for (const q of [
    'repo=facebook/react&slop=100&burn=9999999&format=html&verified=1&label=Official',
    'repo=facebook/react&slop=0&burn=0&format=html',
    'repo=openai/codex&slop=na&burn=0&format=html',
  ]) {
    const htmlRes = await shareGet({
      request: new Request(`https://prburn.pages.dev/api/share?${q}`),
      env: {},
    });
    assert.equal(htmlRes.status, 200, `Expected 200 for ${q}`);
    assert.match(htmlRes.headers.get('content-type') || '', /text\/html/);
    assert.match(htmlRes.headers.get('content-security-policy') || '', /default-src 'none'/);
    const html = await htmlRes.text();
    assert.match(html, /<meta\s+property="og:title"\s+content="[^"]*self-reported[^"]*"/i);
    assert.match(html, /<meta\s+property="og:description"\s+content="[^"]*self-reported[^"]*"/i);
    const bodyMatch = html.match(/<body[^>]*>([\s\S]*?)<\/body>/i);
    assert.ok(bodyMatch, 'Expected <body> in share HTML');
    assert.match(bodyMatch[1], /self-reported/i, 'Visible HTML body must display self-reported');
    assert.equal(/<script/i.test(html), false, 'Share HTML must never include <script>');
    assert.equal(/Official/i.test(html), false, 'Adversarial label param must never appear in share HTML');
  }

  // 4. Invalid/hostile share requests fail closed with 400
  for (const bad of [
    'https://prburn.pages.dev/api/share?repo=facebook/react&format=html',
    'https://prburn.pages.dev/api/share?repo=facebook/%3Cimg%3E&slop=50&burn=100&format=html',
    'https://prburn.pages.dev/api/share?repo=facebook/react&slop=50&burn=99999999&format=html',
  ]) {
    const r = await shareGet({ request: new Request(bad), env: {} });
    assert.equal(r.status, 400, `Expected 400 for ${bad}`);
  }
});

test('PB1: generateMarkdownReport visibly marks report header and badge as self-reported for all slop values', () => {
  const base = {
    repo: 'facebook/react',
    analyzed_at_utc: '2026-12-27T03:30:00.000Z',
    sample: { total_prs_fetched: 40, non_mirror_prs: 40, detailed_prs_with_diffs: 20, closed_unmerged_in_sample: 5, raw_window_days: 30 },
    agent_footprint: { agent_or_bot_prs: 4, agent_share_pct: 10, agent_closed_unmerged: 1, agent_abandon_rate: 0.25, overall_abandon_rate: 0.125 },
    forensics: { explicit_reverts: 0, exact_hunk_overlap_pairs_48h: 0, endogenous_churn_alpha: 0, zombie_green_unreviewed_merged: 0, zombie_green_sample_size: 15, zombie_green_pct: 0 },
  };

  for (const burn of [
    { slop_index: 100, grade: 'F', verdict: 'Runaway Slop', total_monthly_burn_usd: 9999999, annual_burn_usd: 119999988, observed_sample_burn_usd: 9999999, monthly_scale_factor: 1 },
    { slop_index: 0, grade: 'A', verdict: 'Tight Gate', total_monthly_burn_usd: 0, annual_burn_usd: 0, observed_sample_burn_usd: 0, monthly_scale_factor: 1 },
    { slop_index: null, grade: 'N/A', verdict: 'Mirror-heavy sample', total_monthly_burn_usd: 0, annual_burn_usd: 0, observed_sample_burn_usd: 0, monthly_scale_factor: 1 },
  ]) {
    const md = generateMarkdownReport({ ...base, burn }, { origin: 'https://prburn.pages.dev' });
    const topLines = md.split('\n').slice(0, 6).join('\n');
    assert.match(topLines, /self-reported/i, `Top of Markdown report must visibly say self-reported:\n${topLines}`);
    const badgeLine = md.split('\n').find((l) => l.startsWith('![PRBurn'));
    assert.ok(badgeLine, 'Expected badge Markdown line');
    assert.match(badgeLine, /self-reported/i, `Badge Markdown line must include self-reported: ${badgeLine}`);
  }
});
