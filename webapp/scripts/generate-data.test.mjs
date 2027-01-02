import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const scriptsDir = fileURLToPath(new URL('.', import.meta.url));

test('committed generated dossier data is fresh (generate:data --check)', () => {
  const output = execFileSync(
    process.execPath,
    [path.join(scriptsDir, 'generate-data.mjs'), '--check'],
    { encoding: 'utf8' },
  );
  assert.match(output, /up to date/);
});
