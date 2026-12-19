#!/usr/bin/env node
// Compare all regime/control IDs in two OSCAL crosswalk snapshots.
// Usage: node scripts/oscal_diff.mjs prev.json next.json [--allow]
// Exit codes: 0 unchanged/approved; 2 unapproved control drift; 3 invalid input.
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

/**
 * Assert that a parsed snapshot component is a non-array object.
 * @param {unknown} value Value to validate.
 * @param {string} label Component name used in the diagnostic.
 */
function assertObject(value, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new TypeError(`${label} must be an object`);
  }
}

/**
 * Compare strings by UTF-16 code units for locale-independent output ordering.
 * @param {string} left First string.
 * @param {string} right Second string.
 * @returns {-1|0|1} Stable lexical comparison result.
 */
function compareStrings(left, right) {
  return left < right ? -1 : left > right ? 1 : 0;
}

/**
 * Normalize a regime's control records to unique, sorted identifiers.
 * @param {unknown} controls Control list from the snapshot.
 * @param {string} regimeName Name of the containing regime.
 * @returns {string[]} Sorted control identifiers.
 */
function normalizeControlIds(controls, regimeName) {
  if (!Array.isArray(controls)) {
    throw new TypeError(`controls must be an array for regime: ${regimeName}`);
  }
  const ids = controls.map((control) => {
    if (typeof control === 'string') return control.trim();
    if (control && typeof control === 'object' && !Array.isArray(control)) {
      return typeof control.id === 'string' ? control.id.trim() : '';
    }
    return '';
  });
  if (ids.some((id) => id.length === 0)) {
    throw new TypeError(`every control must have a non-empty string ID for regime: ${regimeName}`);
  }
  if (new Set(ids).size !== ids.length) {
    throw new TypeError(`duplicate control IDs found for regime: ${regimeName}`);
  }
  return ids.sort();
}

/**
 * Validate and deterministically normalize an OSCAL snapshot.
 * @param {unknown} document Snapshot object from JSON.
 * @returns {{revision: string, regimes: Record<string, string[]>}} Normalized snapshot.
 */
export function normalizeSnapshot(document) {
  assertObject(document, 'snapshot');
  const revision = document.rev ?? document.revision ?? document.catalog_rev;
  if (typeof revision !== 'string' && typeof revision !== 'number') {
    throw new TypeError('snapshot must include a non-empty revision or catalog_rev');
  }
  const normalizedRevision = String(revision).trim();
  if (normalizedRevision === '') {
    throw new TypeError('snapshot must include a non-empty revision or catalog_rev');
  }

  assertObject(document.regimes, 'regimes');
  // A null-prototype object safely stores identifiers such as "__proto__".
  const normalized = Object.create(null);
  for (const [rawName, controls] of Object.entries(document.regimes)) {
    const name = rawName.trim();
    if (name === '') throw new TypeError('regime names cannot be empty');
    if (Object.hasOwn(normalized, name)) {
      throw new TypeError(`duplicate regime names after trimming: ${name}`);
    }
    normalized[name] = normalizeControlIds(controls, name);
  }
  if (Object.keys(normalized).length === 0) {
    throw new TypeError('snapshot must contain unique control IDs for at least one regime');
  }
  const sortedRegimes = Object.fromEntries(
    Object.entries(normalized).sort(([left], [right]) => compareStrings(left, right)),
  );
  return { revision: normalizedRevision, regimes: sortedRegimes };
}

/**
 * Compute added and removed control IDs across every regime in two snapshots.
 * @param {unknown} previousInput Previous snapshot.
 * @param {unknown} nextInput Candidate snapshot.
 * @returns {{previousRevision: string, nextRevision: string, changedRegimes: Array<{regime: string, added: string[], removed: string[]}>}} Drift summary.
 */
export function diffSnapshots(previousInput, nextInput) {
  const previous = normalizeSnapshot(previousInput);
  const next = normalizeSnapshot(nextInput);
  const names = [...new Set([
    ...Object.keys(previous.regimes),
    ...Object.keys(next.regimes),
  ])].sort(compareStrings);
  const changedRegimes = [];
  for (const regime of names) {
    const before = new Set(previous.regimes[regime] ?? []);
    const after = new Set(next.regimes[regime] ?? []);
    const added = [...after].filter((id) => !before.has(id)).sort();
    const removed = [...before].filter((id) => !after.has(id)).sort();
    if (added.length > 0 || removed.length > 0) {
      changedRegimes.push({ regime, added, removed });
    }
  }
  return {
    previousRevision: previous.revision,
    nextRevision: next.revision,
    changedRegimes,
  };
}

/**
 * Parse CLI arguments, print OSCAL drift, and set the documented exit code.
 * @returns {void}
 */
function main() {
  const args = process.argv.slice(2);
  const allow = args.includes('--allow');
  const paths = args.filter((arg) => arg !== '--allow');
  if (paths.length !== 2 || args.some((arg) => arg.startsWith('--') && arg !== '--allow')) {
    process.stderr.write('usage: node scripts/oscal_diff.mjs <prev.json> <next.json> [--allow]\n');
    process.exitCode = 3;
    return;
  }
  try {
    const previous = JSON.parse(readFileSync(paths[0], 'utf8'));
    const next = JSON.parse(readFileSync(paths[1], 'utf8'));
    const result = diffSnapshots(previous, next);
    const revisionStatus = result.previousRevision === result.nextRevision ? 'unchanged' : 'changed';
    for (const change of result.changedRegimes) {
      process.stdout.write(`Delta_OSCAL ${change.regime}: +${change.added.length} / -${change.removed.length}\n`);
      change.added.forEach((id) => process.stdout.write(`  + ${id}\n`));
      change.removed.forEach((id) => process.stdout.write(`  - ${id}\n`));
    }
    if (result.changedRegimes.length > 0 && !allow) {
      process.stderr.write('OSCAL control drift detected; maintainer review and oscal-drift-approved label are required.\n');
      process.exitCode = 2;
      return;
    }
    process.stdout.write(`Delta_OSCAL: rev ${result.previousRevision} -> ${result.nextRevision} (${revisionStatus}), drift regimes: ${result.changedRegimes.length}\n`);
    process.stdout.write(result.changedRegimes.length > 0
      ? 'OSCAL CONTROL DRIFT EXPLICITLY APPROVED\n'
      : 'OSCAL CONTROL SET UNCHANGED\n');
    process.exitCode = 0;
  } catch (error) {
    process.stderr.write(`OSCAL diff failed: ${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 3;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main();
}
