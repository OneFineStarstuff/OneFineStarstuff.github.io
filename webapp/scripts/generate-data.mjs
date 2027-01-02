import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { dossierSortKey, parseDossier } from './lib/parse-dossier.mjs';

const webappDir = fileURLToPath(new URL('../', import.meta.url));
const repoRoot = fileURLToPath(new URL('../../', import.meta.url));
const outDir = path.join(webappDir, 'src/data/generated');

const DOSSIER_FILE_RE = /^GIEN_Daily_Dossier_\d{4}-\d{2}-\d{2}\.md$/;
const HEADER = '// GENERATED FILE - DO NOT EDIT. Regenerate with: npm run generate:data\n';
const checkMode = process.argv.includes('--check');

const files = readdirSync(repoRoot)
  .filter((f) => DOSSIER_FILE_RE.test(f))
  .sort();

if (files.length === 0) {
  console.error('ERROR: no GIEN_Daily_Dossier_YYYY-MM-DD.md files found at repository root.');
  process.exit(1);
}

const entries = files.map((file) => {
  const md = readFileSync(path.join(repoRoot, file), 'utf8');
  return { file, result: parseDossier(md, file) };
});

entries.sort((a, b) =>
  dossierSortKey(a.result.dossier.dossierId).localeCompare(
    dossierSortKey(b.result.dossier.dossierId),
  ),
);

const latest = entries[entries.length - 1];

if (!latest.result.ok) {
  console.error('ERROR: latest dossier ' + latest.file + ' failed strict sealed-anchor validation:');
  for (const error of latest.result.errors) console.error('  - ' + error);
  console.error('Fix the dossier or the parser before building. Refusing to generate stale data.');
  process.exit(1);
}

const latestDossier = latest.result.dossier;

const latestInterface = [
  'export interface GeneratedDossier {',
  '  dossierId: string;',
  '  source: string;',
  '  window: string;',
  '  merkleRoot: string;',
  '  artefacts: number | null;',
  '  signatures: { algorithm: string; value: string }[];',
  '  checklist: string[];',
  '  headlines: {',
  '    systemicRisk: { label: string; detail: string };',
  '    attestation: { label: string; detail: string };',
  '    zkml: { label: string; detail: string };',
  '  };',
  '  continuityProtocols: string;',
  '  alertLevel: string;',
  '  provenanceLabel: string;',
  '}',
  '',
].join('\n');

const latestTs =
  HEADER +
  latestInterface +
  'export const latestDossier: GeneratedDossier = ' +
  JSON.stringify(latestDossier, null, 2) +
  ';\n';

const manifest = entries.map((entry) => ({
  file: entry.file,
  dossierId: entry.result.dossier.dossierId,
  window: entry.result.dossier.window,
  merkleRoot: entry.result.dossier.merkleRoot,
  status: entry.result.ok ? 'ok' : 'warning',
  errors: entry.result.errors,
  warnings: entry.result.warnings,
}));

const manifestInterface = [
  'export interface DossierManifestEntry {',
  '  file: string;',
  '  dossierId: string | null;',
  '  window: string | null;',
  '  merkleRoot: string | null;',
  "  status: 'ok' | 'warning';",
  '  errors: string[];',
  '  warnings: string[];',
  '}',
  '',
].join('\n');

const manifestTs =
  HEADER +
  manifestInterface +
  'export const dossierManifest: DossierManifestEntry[] = ' +
  JSON.stringify(manifest, null, 2) +
  ';\n';

const latestJson = JSON.stringify(latestDossier, null, 2) + '\n';

const outputs = [
  { name: 'latest.ts', content: latestTs },
  { name: 'manifest.ts', content: manifestTs },
  { name: 'latest.json', content: latestJson },
];

if (checkMode) {
  let stale = false;
  for (const output of outputs) {
    const target = path.join(outDir, output.name);
    let current = null;
    try {
      current = readFileSync(target, 'utf8');
    } catch {
      current = null;
    }
    if (current !== output.content) {
      console.error(
        'STALE GENERATED FILE: src/data/generated/' +
          output.name +
          ' is missing or out of date. Run "npm run generate:data" and commit the result.',
      );
      stale = true;
    }
  }
  if (stale) process.exit(1);
  console.log('Generated dossier data is up to date (' + latestDossier.dossierId + ').');
} else {
  mkdirSync(outDir, { recursive: true });
  for (const output of outputs) {
    writeFileSync(path.join(outDir, output.name), output.content);
  }
  const warned = manifest.filter((m) => m.status !== 'ok').length;
  console.log(
    'Generated dossier data: ' +
      entries.length +
      ' dossier(s) scanned, latest=' +
      latestDossier.dossierId +
      ' (' +
      latestDossier.source +
      '), ' +
      warned +
      ' older dossier(s) with warnings.',
  );
}
