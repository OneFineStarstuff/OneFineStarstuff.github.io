#!/usr/bin/env node
// Turn compliance/crosswalk.yaml into the JSON snapshot oscal_diff.mjs already accepts.
// Usage: node scripts/crosswalk_snapshot.mjs <crosswalk.yaml> <out.json>
// Exit codes: 0 written; 3 usage error.
import { readFileSync, writeFileSync } from 'node:fs';
import process from 'node:process';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import YAML from 'yaml';

/**
 * Creates a deterministic OSCAL-compatible snapshot keyed by stable regime identifiers.
 * @param {object} doc Parsed crosswalk document.
 * @returns {{rev: string, regimes: Record<string, string[]>}} Snapshot revision and controls.
 */
export function createCrosswalkSnapshot(doc) {
  const regimes = Object.create(null);
  for (const regime of doc.regimes ?? []) {
    const key = typeof regime.id === 'string' && regime.id.trim() !== ''
      ? regime.id.trim()
      : regime.name;
    if (typeof key !== 'string' || key.trim() === '') {
      throw new TypeError('every regime must have a non-empty id or name');
    }
    if (Object.hasOwn(regimes, key)) {
      throw new TypeError(`duplicate regime identifier: ${key}`);
    }
    regimes[key] = (regime.controls ?? []).map((control) => control.id);
  }
  return { rev: String(doc.catalog_rev), regimes };
}

/** Reads the YAML crosswalk and writes its stable JSON snapshot to the requested path. */
function main() {
  const [src, dest] = process.argv.slice(2);
  if (!src || !dest) {
    process.stderr.write('usage: node scripts/crosswalk_snapshot.mjs <crosswalk.yaml> <out.json>\n');
    process.exitCode = 3;
    return;
  }

  const doc = YAML.parse(readFileSync(src, 'utf-8'));
  const snapshot = createCrosswalkSnapshot(doc);
  writeFileSync(dest, JSON.stringify(snapshot));
  process.stdout.write(
    `SNAPSHOT ${dest} rev ${doc.catalog_rev} regimes ${Object.keys(snapshot.regimes).length}\n`,
  );
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main();
}
