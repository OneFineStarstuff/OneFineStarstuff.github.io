#!/usr/bin/env node
// A2/A3 (WP-140): static build-artifact smoke test, not a browser E2E test.
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';

const dist = resolve('webapp/dist');
const indexPath = join(dist, 'index.html');

if (!existsSync(indexPath)) {
  console.error('WEBAPP BUILD CHECK FAILED: webapp/dist/index.html is missing');
  process.exit(1);
}

const indexHtml = readFileSync(indexPath, 'utf8');
if (!indexHtml.includes('<script type="module"')) {
  console.error('WEBAPP BUILD CHECK FAILED: index.html has no Vite module entry point');
  process.exit(1);
}

const assetRoot = join(dist, 'assets');
if (!existsSync(assetRoot)) {
  console.error('WEBAPP BUILD CHECK FAILED: webapp/dist/assets is missing');
  process.exit(1);
}

function collectJavaScript(directory) {
  const results = [];
  for (const name of readdirSync(directory)) {
    const fullPath = join(directory, name);
    const stat = statSync(fullPath);
    if (stat.isDirectory()) {
      results.push(...collectJavaScript(fullPath));
    } else if (name.endsWith('.js')) {
      results.push(fullPath);
    }
  }
  return results;
}

const bundles = collectJavaScript(assetRoot);
if (bundles.length === 0) {
  console.error('WEBAPP BUILD CHECK FAILED: no JavaScript bundles were emitted');
  process.exit(1);
}

const content = bundles.map((file) => readFileSync(file, 'utf8')).join('\n');
const requiredMarkers = [
  ['classification banner', 'FICTIONAL GOVERNANCE SIMULATION'],
  ['simulation disclaimer', 'Fictional-simulation disclaimer'],
  ['p(doom) index label', 'p(doom)'],
];

const missing = requiredMarkers
  .filter(([, marker]) => !content.includes(marker))
  .map(([label]) => label);

if (missing.length > 0) {
  console.error('WEBAPP BUILD CHECK FAILED: missing bundle markers: ' + missing.join(', '));
  process.exit(1);
}

console.log(
  'WEBAPP BUILD CHECK PASSED: ' +
  requiredMarkers.map(([label]) => label).join(', '),
);
