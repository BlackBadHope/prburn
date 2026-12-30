#!/usr/bin/env node
/**
 * Cross-platform zero-dependency test runner (Node 20+ on Ubuntu, macOS, and Windows).
 * Avoids shell glob expansion differences between bash and cmd.exe.
 */

import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const TEST_DIR = path.resolve(__dirname, '..', 'tests');

const testFiles = fs
  .readdirSync(TEST_DIR)
  .filter((name) => name.endsWith('.test.mjs'))
  .sort()
  .map((name) => path.join(TEST_DIR, name));

if (testFiles.length === 0) {
  console.error('No *.test.mjs files found in tests/.');
  process.exit(1);
}

const result = spawnSync(process.execPath, ['--test', ...testFiles], {
  stdio: 'inherit',
});

process.exit(result.status ?? 1);
