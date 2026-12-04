#!/usr/bin/env node
// A7 (WP-140): compare OSCAL control IDs from repository YAML or legacy JSON snapshots.
// Usage: node scripts/oscal_diff.mjs <previous.yaml|json> <current.yaml|json> [--allow]
// Exit codes: 0 no control drift (or explicitly approved); 2 unapproved control drift; 3 invalid input.
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

function requireObject(value, description) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new TypeError(description + ' must be an object');
  }
}

function normalizeControlIds(controls, regimeName) {
  if (!Array.isArray(controls)) {
    throw new TypeError('controls must be an array for regime: ' + regimeName);
  }

  const ids = controls.map((control) => {
    if (typeof control === 'string') return control;
    if (control && typeof control === 'object' && !Array.isArray(control)) return control.id;
    return undefined;
  });

  if (ids.some((id) => typeof id !== 'string' || id.trim() === '')) {
    throw new TypeError('every control must have a non-empty string ID for regime: ' + regimeName);
  }

  const sorted = [...ids].sort();
  if (new Set(sorted).size !== sorted.length) {
    throw new TypeError('duplicate control IDs found for regime: ' + regimeName);
  }
  return sorted;
}

export function normalizeSnapshot(document) {
  requireObject(document, 'crosswalk snapshot');

  const revision = document.revision ?? document.catalog_rev ?? document.rev ?? document.version;
  if (typeof revision !== 'string' && typeof revision !== 'number') {
    throw new TypeError('snapshot must include revision, catalog_rev, rev, or version');
  }

  const regimes = {};
  if (Array.isArray(document.regimes)) {
    for (const regime of document.regimes) {
      requireObject(regime, 'regime');
      if (typeof regime.name !== 'string' || regime.name.trim() === '') {
        throw new TypeError('each regime must have a non-empty name');
      }
      if (Object.hasOwn(regimes, regime.name)) {
        throw new TypeError('duplicate regime name: ' + regime.name);
      }
      regimes[regime.name] = normalizeControlIds(regime.controls, regime.name);
    }
  } else {
    requireObject(document.regimes, 'regimes');
    for (const [name, controls] of Object.entries(document.regimes)) {
      if (!name.trim()) throw new TypeError('regime names cannot be empty');
      regimes[name] = normalizeControlIds(controls, name);
    }
  }

  if (Object.keys(regimes).length === 0) {
    throw new TypeError('snapshot must contain at least one regime');
  }

  return {
    revision: String(revision),
    regimes: Object.fromEntries(
      Object.entries(regimes).sort(([left], [right]) => left.localeCompare(right)),
    ),
  };
}

export function diffSnapshots(previousInput, nextInput) {
  const previous = normalizeSnapshot(previousInput);
  const next = normalizeSnapshot(nextInput);
  const names = [...new Set([
    ...Object.keys(previous.regimes),
    ...Object.keys(next.regimes),
  ])].sort();

  const changedRegimes = [];
  for (const regime of names) {
    const before = new Set(previous.regimes[regime] ?? []);
    const after = new Set(next.regimes[regime] ?? []);
    const added = [...after].filter((id) => !before.has(id)).sort();
    const removed = [...before].filter((id) => !after.has(id)).sort();
    if (added.length || removed.length) changedRegimes.push({ regime, added, removed });
  }

  return {
    previousRevision: previous.revision,
    nextRevision: next.revision,
    changedRegimes,
  };
}

async function readSnapshot(filePath) {
  const source = readFileSync(filePath, 'utf8');
  if (filePath.toLowerCase().endsWith('.json')) {
    return normalizeSnapshot(JSON.parse(source));
  }
  const { parse } = await import('yaml');
  return normalizeSnapshot(parse(source));
}

async function main() {
  const args = process.argv.slice(2);
  const allow = args.includes('--allow');
  const paths = args.filter((arg) => arg !== '--allow');

  if (paths.length !== 2) {
    console.error('usage: node scripts/oscal_diff.mjs <previous.yaml|json> <current.yaml|json> [--allow]');
    process.exitCode = 3;
    return;
  }

  try {
    const previous = await readSnapshot(paths[0]);
    const next = await readSnapshot(paths[1]);
    const result = diffSnapshots(previous, next);

    console.log('Delta_OSCAL revision: ' + result.previousRevision + ' -> ' + result.nextRevision);
    for (const change of result.changedRegimes) {
      console.log('Delta_OSCAL ' + change.regime + ': +' + change.added.length + ' / -' + change.removed.length);
      change.added.forEach((id) => console.log('  + ' + id));
      change.removed.forEach((id) => console.log('  - ' + id));
    }

    if (result.changedRegimes.length && !allow) {
      console.error('OSCAL control drift detected. A maintainer must apply the oscal-drift-approved label after review.');
      process.exitCode = 2;
      return;
    }

    console.log(result.changedRegimes.length ? 'OSCAL DRIFT EXPLICITLY ALLOWED' : 'OSCAL CONTROL SET UNCHANGED');
    process.exitCode = 0;
  } catch (error) {
    console.error('OSCAL diff failed:', error instanceof Error ? error.message : String(error));
    process.exitCode = 3;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await main();
}
