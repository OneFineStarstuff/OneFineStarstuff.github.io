#!/usr/bin/env node
// A7 (WP-114): convert the canonical compliance crosswalk into an OSCAL drift snapshot.
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import process from 'node:process';
import YAML from 'yaml';

const FOCUSED_REGIMES = [
  ['eu-ai-act', 'EU AI Act'],
  ['dora', 'DORA'],
];

export function createOperationalSnapshot(document) {
  if (!document || !Array.isArray(document.regimes)) {
    throw new TypeError('Crosswalk must contain a regimes array.');
  }
  if (document.catalog_rev === undefined || document.catalog_rev === null) {
    throw new TypeError('Crosswalk must contain catalog_rev.');
  }

  const regimes = {};
  for (const [id, label] of FOCUSED_REGIMES) {
    const regime = document.regimes.find((entry) => entry.id === id);
    if (!regime || !Array.isArray(regime.controls)) {
      throw new Error('Missing required OSCAL regime or controls: ' + id);
    }
    const controlIds = regime.controls.map((control) => control.id);
    if (controlIds.some((controlId) => typeof controlId !== 'string' || !controlId)) {
      throw new TypeError('Invalid control identifier in regime: ' + id);
    }
    regimes[label] = [...new Set(controlIds)].sort();
  }

  return {
    rev: String(document.catalog_rev),
    regimes,
  };
}

function main() {
  const inputPath = process.argv[2];
  if (!inputPath) {
    console.error('usage: node scripts/crosswalk_snapshot.mjs <crosswalk.yaml>');
    process.exit(3);
  }
  const document = YAML.parse(readFileSync(inputPath, 'utf-8'));
  process.stdout.write(JSON.stringify(createOperationalSnapshot(document), null, 2) + '\n');
}

const invokedPath = process.argv[1]
  ? pathToFileURL(resolve(process.argv[1])).href
  : null;
if (invokedPath === import.meta.url) {
  try {
    main();
  } catch (error) {
    console.error('OSCAL SNAPSHOT INVALID:', error instanceof Error ? error.message : String(error));
    process.exit(1);
  }
}
