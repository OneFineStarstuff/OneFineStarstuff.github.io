#!/usr/bin/env node
// Turn compliance/crosswalk.yaml into the JSON snapshot oscal_diff.mjs already accepts.
// Usage: node scripts/crosswalk_snapshot.mjs <crosswalk.yaml> <out.json>
// Exit codes: 0 written; 3 usage error.
import { readFileSync, writeFileSync } from 'node:fs';
import process from 'node:process';
import YAML from 'yaml';

const [src, dest] = process.argv.slice(2);
if (!src || !dest) {
  process.stderr.write('usage: node scripts/crosswalk_snapshot.mjs <crosswalk.yaml> <out.json>\n');
  process.exit(3);
}

const doc = YAML.parse(readFileSync(src, 'utf-8'));
const regimes = {};
for (const regime of doc.regimes ?? []) {
  regimes[regime.name] = (regime.controls ?? []).map((control) => control.id);
}

writeFileSync(dest, JSON.stringify({ rev: String(doc.catalog_rev), regimes }));
process.stdout.write(
  `SNAPSHOT ${dest} rev ${doc.catalog_rev} regimes ${Object.keys(regimes).length}\n`,
);
