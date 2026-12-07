#!/usr/bin/env node
// Compare every regime/control ID in two YAML crosswalks or legacy JSON snapshots.
// Exit codes: 0 unchanged or explicitly approved; 2 unapproved drift; 3 bad input.
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

function requireObject(value, description) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new TypeError(`${description} must be an object`);
  }
}

function normalizeControlIds(controls, regimeName) {
  if (!Array.isArray(controls)) {
    throw new TypeError(`controls must be an array for regime: ${regimeName}`);
  }

  const ids = controls.map((control) => {
    if (typeof control === 'string') return control;
    if (control && typeof control === 'object' && !Array.isArray(control)) {
      return control.id;
    }
    return undefined;
  });

  if (ids.some((id) => typeof id !== 'string' || id.trim() === '')) {
    throw new TypeError(
      `every control must have a non-empty string ID for regime: ${regimeName}`,
    );
  }
  if (new Set(ids).size !== ids.length) {
    throw new TypeError(`duplicate control IDs found for regime: ${regimeName}`);
  }
  return [...ids].sort();
}

export function normalizeSnapshot(document) {
  requireObject(document, 'crosswalk snapshot');
  const revision =
    document.catalog_rev ?? document.revision ?? document.rev ?? document.version;
  if (typeof revision !== 'string' && typeof revision !== 'number') {
    throw new TypeError('snapshot must include a revision or catalog_rev');
  }

  const regimes = {};
  if (Array.isArray(document.regimes)) {
    for (const regime of document.regimes) {
      requireObject(regime, 'regime');
      if (typeof regime.name !== 'string' || regime.name.trim() === '') {
        throw new TypeError('each regime must have a non-empty name');
      }
      if (Object.hasOwn(regimes, regime.name)) {
        throw new TypeError(`duplicate regime name: ${regime.name}`);
      }
      regimes[regime.name] = normalizeControlIds(regime.controls, regime.name);
    }
  } else {
    requireObject(document.regimes, 'regimes');
    for (const [name, controls] of Object.entries(document.regimes)) {
      if (name.trim() === '') throw new TypeError('regime names cannot be empty');
      regimes[name] = normalizeControlIds(controls, name);
    }
  }

  if (Object.keys(regimes).length === 0) {
    throw new TypeError('snapshot must contain at least one regime');
  }
  const sortedRegimes = Object.fromEntries(
    Object.entries(regimes).sort(([left], [right]) =>
      left < right ? -1 : left > right ? 1 : 0,
    ),
  );
  return { revision: String(revision), regimes: sortedRegimes };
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
    if (added.length || removed.length) {
      changedRegimes.push({ regime, added, removed });
    }
  }
  return {
    previousRevision: previous.revision,
    nextRevision: next.revision,
    changedRegimes,
  };
}

async function readSnapshot(filePath) {
  const source = readFileSync(filePath, 'utf8');
  const document = filePath.toLowerCase().endsWith('.json')
    ? JSON.parse(source)
    : (await import('yaml')).parse(source);
  return normalizeSnapshot(document);
}

async function main() {
  const args = process.argv.slice(2);
  const allow = args.includes('--allow');
  const paths = args.filter((arg) => arg !== '--allow');
  if (paths.length !== 2) {
    console.error(
      'usage: node scripts/oscal_diff.mjs <previous.yaml|json> <current.yaml|json> [--allow]',
    );
    process.exitCode = 3;
    return;
  }

  try {
    const result = diffSnapshots(
      await readSnapshot(paths[0]),
      await readSnapshot(paths[1]),
    );
    console.log(
      `Delta_OSCAL revision: ${result.previousRevision} -> ${result.nextRevision}`,
    );
    for (const change of result.changedRegimes) {
      console.log(
        `Delta_OSCAL {change.regime}: +{change.added.length} / -{change.removed.length}`,
      );
      change.added.forEach((id) => console.log(`  + ${id}`));
      change.removed.forEach((id) => console.log(`  - ${id}`));
    }
    if (result.changedRegimes.length > 0 && !allow) {
      console.error(
        'OSCAL control drift detected; maintainer review and oscal-drift-approved label are required.',
      );
      process.exitCode = 2;
      return;
    }
    console.log(
      result.changedRegimes.length > 0
        ? 'OSCAL CONTROL DRIFT EXPLICITLY APPROVED'
        : 'OSCAL CONTROL SET UNCHANGED',
    );
    process.exitCode = 0;
  } catch (error) {
    console.error(
      'OSCAL diff failed:',
      error instanceof Error ? error.message : String(error),
    );
    process.exitCode = 3;
  }
}

if (
  process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href
) {
  await main();
}
