import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

test('PB5: GitHub Actions CI workflow exists with Ubuntu+Windows Node 20/22 unit tests, Playwright E2E, and actionlint', () => {
  const ciPath = path.join(ROOT, '.github/workflows/ci.yml');
  assert.equal(fs.existsSync(ciPath), true, 'Missing .github/workflows/ci.yml');
  const yml = fs.readFileSync(ciPath, 'utf8');

  assert.match(yml, /\bon:/);
  assert.match(yml, /\bpush:/);
  assert.match(yml, /\bpull_request:/);
  assert.match(yml, /ubuntu-latest/);
  assert.match(yml, /windows-latest/);
  assert.match(yml, /\b20\b/);
  assert.match(yml, /\b22\b/);
  assert.match(yml, /npm run check/);
  assert.match(yml, /npm test/);
  assert.match(yml, /playwright/i);
  assert.match(yml, /browser_e2e\.mjs/);
  assert.match(yml, /actionlint/);
});

test('PB5: Playwright browser E2E test script exists and checks demo-scan, console errors, pageerror, CSP violations, and zero innerHTML', () => {
  const e2ePath = path.join(ROOT, 'tests/browser_e2e.mjs');
  assert.equal(fs.existsSync(e2ePath), true, 'Missing tests/browser_e2e.mjs');
  const src = fs.readFileSync(e2ePath, 'utf8');

  assert.match(src, /securitypolicyviolation/);
  assert.match(src, /pageerror/);
  assert.match(src, /console/);
  assert.match(src, /public\/_headers|_headers/);
  assert.match(src, /btn-load-sample-offline|live-scan-form/);
  assert.match(src, /innerHTML/);
});

test('PB5: package.json supports Node >=20 with zero runtime dependencies and cross-platform test runner', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.dependencies, undefined, 'package.json must keep zero runtime dependencies');
  assert.equal(pkg.devDependencies, undefined, 'package.json must keep zero devDependencies');
  assert.match(String(pkg.engines?.node || ''), />=20/);
  assert.equal(
    String(pkg.scripts?.test || '').includes('*.test.mjs'),
    false,
    'npm test must not rely on unexpanded *.test.mjs shell globs that fail on Windows Node 20'
  );
});
