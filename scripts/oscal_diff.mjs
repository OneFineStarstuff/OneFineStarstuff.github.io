#!/usr/bin/env node
// A7 (WP-114): Delta_OSCAL diff for EU AI Act and DORA.
// Preferred CI usage: node scripts/oscal_diff.mjs --base origin/main
// Legacy usage: node scripts/oscal_diff.mjs prev.json next.json [--allow]
// Exit codes: 0 no drift or explicitly allowed drift; 2 unexpected drift; 3 usage/input error.
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import YAML from 'yaml';

const args = process.argv.slice(2);
const allow = args.includes('--allow');
const focus = ['EU AI Act', 'DORA'];

function fromCrosswalk(text, label) {
  const doc = YAML.parse(text);
  if (!doc || !Array.isArray(doc.regimes)) {
    throw new Error(label + ' must contain a regimes array');
  }

  const regimes = {};
  for (const regime of doc.regimes) {
    if (!focus.includes(regime.name)) continue;
    if (!Array.isArray(regime.controls)) {
      throw new Error(label + ': ' + regime.name + ' must contain a controls array');
    }
    regimes[regime.name] = regime.controls.map((control) => control.id).sort();
  }

  return { rev: String(doc.catalog_rev ?? 'unknown'), regimes };
}

function readSnapshot(path) {
  return JSON.parse(readFileSync(path, 'utf8'));
}

let prev;
let next;
try {
  const baseIndex = args.indexOf('--base');
  if (baseIndex >= 0) {
    const baseRef = args[baseIndex + 1];
    if (!baseRef) throw new Error('missing ref after --base');
    const previousYaml = execFileSync(
      'git',
      ['show', baseRef + ':compliance/crosswalk.yaml'],
      { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }
    );
    const currentYaml = readFileSync('compliance/crosswalk.yaml', 'utf8');
    prev = fromCrosswalk(previousYaml, 'base crosswalk');
    next = fromCrosswalk(currentYaml, 'working crosswalk');
  } else {
    const positional = args.filter((arg) => arg !== '--allow');
    if (positional.length !== 2) {
      console.error(
        'usage: node scripts/oscal_diff.mjs --base <git-ref> [--allow] OR ' +
          'node scripts/oscal_diff.mjs <prev.json> <next.json> [--allow]'
      );
      process.exit(3);
    }
    prev = readSnapshot(positional[0]);
    next = readSnapshot(positional[1]);
  }
} catch (error) {
  console.error('OSCAL DIFF INPUT ERROR:', error instanceof Error ? error.message : String(error));
  process.exit(3);
}

let drift = 0;
for (const regime of focus) {
  const a = new Set(prev.regimes?.[regime] ?? []);
  const b = new Set(next.regimes?.[regime] ?? []);
  const added = [...b].filter((control) => !a.has(control)).sort();
  const removed = [...a].filter((control) => !b.has(control)).sort();

  if (added.length || removed.length) drift++;
  console.log('Delta_OSCAL ' + regime + ': +' + added.length + ' / -' + removed.length);
  added.forEach((control) => console.log('  + ' + control));
  removed.forEach((control) => console.log('  - ' + control));
}

console.log(
  'Delta_OSCAL: rev ' +
    prev.rev +
    ' -> ' +
    next.rev +
    ' (' +
    (prev.rev !== next.rev ? 'changed' : 'unchanged') +
    '), drift regimes: ' +
    drift
);

process.exit(drift && !allow ? 2 : 0);
