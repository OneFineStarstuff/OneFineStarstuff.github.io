#!/usr/bin/env node
// A7 (WP-114): compare crosswalk control IDs for EU AI Act and DORA.
// Usage: node scripts/oscal_diff.mjs <prev.json> <next.json> [--allow]
//     or node scripts/oscal_diff.mjs --base <40-character commit SHA>
// Exit codes: 0 no drift; 2 drift without --allow; 3 invalid input.
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import process from 'node:process';
import YAML from 'yaml';
import Ajv from 'ajv/dist/2020.js';

const focus = ['EU AI Act', 'DORA'];
const args = process.argv.slice(2);
const allow = args.includes('--allow');

function crosswalkSnapshot(text) {
  const doc = YAML.parse(text);
  const schema = JSON.parse(readFileSync('schemas/crosswalk.schema.json', 'utf8'));
  const validate = new Ajv({ allErrors: true }).compile(schema);
  if (!validate(doc)) throw new Error('invalid crosswalk: ' + JSON.stringify(validate.errors));
  const regimes = {};
  for (const name of focus) {
    const matches = doc.regimes.filter((regime) => regime.name === name);
    if (matches.length !== 1) throw new Error(`crosswalk must contain exactly one ${name} regime`);
    const ids = matches[0].controls.map((control) => control.id);
    if (new Set(ids).size !== ids.length) throw new Error(`duplicate control ID in ${name}`);
    regimes[name] = ids;
  }
  return { rev: doc.catalog_rev, regimes };
}

function validateSnapshot(snapshot) {
  if (!snapshot || typeof snapshot.rev !== 'string' || !snapshot.regimes) {
    throw new Error('snapshot must include a revision and regimes');
  }
  for (const regime of focus) {
    const ids = snapshot.regimes[regime];
    if (!Array.isArray(ids) || !ids.every((id) => typeof id === 'string' && id.length > 0) || new Set(ids).size !== ids.length) {
      throw new Error(`snapshot must contain unique control IDs for ${regime}`);
    }
  }
  return snapshot;
}

try {
  let prev;
  let next;
  if (args[0] === '--base' && args.length === 2 && /^[a-f0-9]{40}$/.test(args[1])) {
    const base = execFileSync('git', ['show', `${args[1]}:compliance/crosswalk.yaml`], { encoding: 'utf8' });
    prev = crosswalkSnapshot(base);
    next = crosswalkSnapshot(readFileSync('compliance/crosswalk.yaml', 'utf8'));
    console.log('Comparing crosswalk control IDs only; this is not a full operational OSCAL catalog diff.');
  } else if ((args.length === 2 || (args.length === 3 && args[2] === '--allow')) && !args[0].startsWith('--')) {
    prev = validateSnapshot(JSON.parse(readFileSync(args[0], 'utf8')));
    next = validateSnapshot(JSON.parse(readFileSync(args[1], 'utf8')));
  } else {
    throw new Error('usage: oscal_diff.mjs <prev.json> <next.json> [--allow] | --base <commit SHA>');
  }
  let drift = 0;
  for (const regime of focus) {
    const a = new Set(prev.regimes[regime]);
    const b = new Set(next.regimes[regime]);
    const added = [...b].filter((id) => !a.has(id));
    const removed = [...a].filter((id) => !b.has(id));
    if (added.length || removed.length) drift++;
    console.log('Delta_OSCAL ' + regime + ': +' + added.length + ' / -' + removed.length);
    added.forEach((id) => console.log('  + ' + id));
    removed.forEach((id) => console.log('  - ' + id));
  }
  console.log('Delta_OSCAL: rev ' + prev.rev + ' -> ' + next.rev + ' (' + (prev.rev !== next.rev ? 'changed' : 'unchanged') + '), drift regimes: ' + drift);
  process.exitCode = drift && !allow ? 2 : 0;
} catch (error) {
  console.error('OSCAL diff error:', error.message);
  process.exitCode = 3;
}
