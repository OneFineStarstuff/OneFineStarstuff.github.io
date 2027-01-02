import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { dossierSortKey, parseDossier } from './lib/parse-dossier.mjs';

const repoRoot = fileURLToPath(new URL('../../', import.meta.url));

const SATURDAY_FORMAT = `# GIEN Daily Dossier — 2027-01-02 (GIEN-DOSSIER-2027-002)

## Header block

- Work package: WP-222
- Dossier: GIEN-DOSSIER-2027-002
- Edition: Saturday WEEKLY-AGGREGATION (no DRILL, college votes HELD)
- Evaluation window: 2027-01-01 09:00 UTC → 2027-01-02 09:00 UTC
- Merkle root (sealed): 0x4b633aff56eba293107074efe17a297d407139c3d6ed1b5afb65599a3752791a
- Chain-linked to: 0xfdbcf0980b979f83c6c56fa071d5ae0c2158d13ae27c3f16374061e5e32eb953 (dossier-001)

## Dashboard checklist

- [x] G-SRI 21.4 (−0.1, new epoch low, 78th improving of last 79)
- [x] S_sys 0.131 (−0.1, new epoch low)
- [x] zkML 99.5% held, p99 3.4 s, DI 0.955 (80th compliant)
- [x] TEE 52/52 at 99.7%; ZTAI-02 79th closed window at 100%
- [x] Domains GREEN (80th); CP GREEN (79th); alert GREEN EL-1

## 4. PQC signature blocks

- ML-DSA-87: 0xa3a15d50af429ce307acf20a4046f60de5aa01965d4dbb1b2f9a8c25d428fb1c
- Falcon-1024: 0x0f49d860211cdec7e1ec3fe6b93062462e72f05fbb3861a8e6fa2dba2832dcfd
- SLH-DSA: 0x6cf06380a3f610abbc2c6cd2211ade7e784ae01719320825ae6bdf4f8d4cbcde
- 26 artefacts sealed; SHA-384 digests; zero ledger gaps.
`;

const FRIDAY_FORMAT = `# GIEN-DOSSIER-2027-001 — Daily GIEN Supervisory Brief & Technical Dossier

**Edition:** Friday 2027-01-01 — NORMAL edition. Evaluation window: 2026-12-31 09:00 UTC → 2027-01-01 09:00 UTC. All values FICTIONAL SIMULATED placeholders.

## Dashboard checklist

- [x] G-SRI 21.5 (−0.1, new epoch low, 77th improving of last 78)
- [x] S_sys 0.132 (−0.001, new epoch low); p(doom) 0.05% HELD at kernel floor
- [x] zkML 99.5% held (p99 3.4 s held; Stage C day 65 on plan; DI 0.954)
- [x] TEE 52/52 at 99.7% (47th ≥ 99.6%), no transients; ZTAI-02 78th closed window at 100%
- [x] Domains GREEN (79th); CP GREEN (78th); TLA+ rev 1223 (93/93)
- [x] Alert GREEN EL-1; evidence sealed, 26 artefacts

## 6. PQC WORM / Merkle-DAG ledger

Zero ledger gaps; frozen Merkle root 0xfdbcf0980b979f83c6c56fa071d5ae0c2158d13ae27c3f16374061e5e32eb953 (chain-linked to dossier-365 root 0x3a91f7c2d05e8b46a17d3c9fe82b4560d71a3e8c9f42b706d5e81a3c2f94b617).

## Evidence sealing

SHA-384 digests, ML-DSA-87 primary, Falcon-1024 high-throughput, SLH-DSA backstop; 26 artefacts sealed.
Signatures: ML-DSA-87 0xe6f656182543bc093a0ba7753a4329755a32391ff5c815ccc56c43f559b9d9ae; Falcon-1024 0xbee77b80a75b3d2e870466f9edc125f52166bb24ce87ce8def3f70684c85c90b; SLH-DSA 0xcde0812941012d9bad2ebabf27cee8a92942448414b240df212f3975e2c05d32. Frozen Merkle root 0xfdbcf0980b979f83c6c56fa071d5ae0c2158d13ae27c3f16374061e5e32eb953.
`;

test('parses Saturday weekly-aggregation dossier format', () => {
  const result = parseDossier(SATURDAY_FORMAT, 'GIEN_Daily_Dossier_2027-01-02.md');
  assert.equal(result.ok, true, result.errors.join('; '));
  const d = result.dossier;
  assert.equal(d.dossierId, 'GIEN-DOSSIER-2027-002');
  assert.equal(d.window, '2027-01-01 09:00 UTC → 2027-01-02 09:00 UTC');
  assert.equal(d.merkleRoot, '0x4b633aff56eba293107074efe17a297d407139c3d6ed1b5afb65599a3752791a');
  assert.equal(d.artefacts, 26);
  assert.equal(d.signatures.length, 3);
  assert.equal(d.signatures[0].value, '0xa3a15d50af429ce307acf20a4046f60de5aa01965d4dbb1b2f9a8c25d428fb1c');
  assert.equal(d.headlines.systemicRisk.label, 'G-SRI 21.4');
  assert.match(d.headlines.systemicRisk.detail, /S_sys 0\.131/);
  assert.equal(d.headlines.attestation.label, 'TEE 52/52');
  assert.equal(d.headlines.zkml.label, '99.5%');
  assert.equal(d.continuityProtocols, 'CP GREEN (79th)');
  assert.equal(d.alertLevel, 'GREEN (EL-1)');
});

test('parses Friday normal dossier format and selects frozen root, not chain-linked root', () => {
  const result = parseDossier(FRIDAY_FORMAT, 'GIEN_Daily_Dossier_2027-01-01.md');
  assert.equal(result.ok, true, result.errors.join('; '));
  const d = result.dossier;
  assert.equal(d.dossierId, 'GIEN-DOSSIER-2027-001');
  assert.equal(d.window, '2026-12-31 09:00 UTC → 2027-01-01 09:00 UTC');
  assert.equal(d.merkleRoot, '0xfdbcf0980b979f83c6c56fa071d5ae0c2158d13ae27c3f16374061e5e32eb953');
  assert.notEqual(d.merkleRoot, '0x3a91f7c2d05e8b46a17d3c9fe82b4560d71a3e8c9f42b706d5e81a3c2f94b617');
  assert.equal(d.signatures.length, 3);
  assert.equal(d.signatures[0].value, '0xe6f656182543bc093a0ba7753a4329755a32391ff5c815ccc56c43f559b9d9ae');
  assert.equal(d.headlines.systemicRisk.label, 'G-SRI 21.5');
  assert.equal(d.continuityProtocols, 'CP GREEN (78th)');
  assert.equal(d.alertLevel, 'GREEN (EL-1)');
});

test('fails strict validation when sealed anchors are missing', () => {
  const result = parseDossier('# GIEN-DOSSIER-2027-003\n\nNo sealed content here.\n', 'bad.md');
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.includes('Merkle root')));
  assert.ok(result.errors.some((e) => e.includes('window')));
  assert.ok(result.errors.some((e) => e.includes('signature')));
  assert.ok(result.errors.some((e) => e.includes('G-SRI')));
});

test('does not truncate hashes longer than 64 hex characters', () => {
  const longHash = '0x' + 'a'.repeat(96);
  const md = SATURDAY_FORMAT.replace(
    '0x4b633aff56eba293107074efe17a297d407139c3d6ed1b5afb65599a3752791a',
    longHash,
  );
  const result = parseDossier(md, 'long.md');
  assert.notEqual(result.dossier.merkleRoot, '0x' + 'a'.repeat(64));
});

test('sorts dossier ids chronologically', () => {
  assert.ok(dossierSortKey('GIEN-DOSSIER-2027-002') > dossierSortKey('GIEN-DOSSIER-2027-001'));
  assert.ok(dossierSortKey('GIEN-DOSSIER-2027-001') > dossierSortKey('GIEN-DOSSIER-2026-365'));
});

test('parses the two latest real sealed dossiers from the corpus', (t) => {
  const latest = path.join(repoRoot, 'GIEN_Daily_Dossier_2027-01-02.md');
  const previous = path.join(repoRoot, 'GIEN_Daily_Dossier_2027-01-01.md');
  if (!existsSync(latest) || !existsSync(previous)) {
    t.skip('corpus dossier files not present');
    return;
  }
  const r2 = parseDossier(readFileSync(latest, 'utf8'), 'GIEN_Daily_Dossier_2027-01-02.md');
  assert.equal(r2.ok, true, r2.errors.join('; '));
  assert.equal(r2.dossier.dossierId, 'GIEN-DOSSIER-2027-002');
  assert.equal(r2.dossier.merkleRoot, '0x4b633aff56eba293107074efe17a297d407139c3d6ed1b5afb65599a3752791a');
  assert.equal(r2.dossier.headlines.systemicRisk.label, 'G-SRI 21.4');
  assert.equal(r2.dossier.signatures.length, 3);

  const r1 = parseDossier(readFileSync(previous, 'utf8'), 'GIEN_Daily_Dossier_2027-01-01.md');
  assert.equal(r1.ok, true, r1.errors.join('; '));
  assert.equal(r1.dossier.dossierId, 'GIEN-DOSSIER-2027-001');
  assert.equal(r1.dossier.merkleRoot, '0xfdbcf0980b979f83c6c56fa071d5ae0c2158d13ae27c3f16374061e5e32eb953');
  assert.equal(r1.dossier.headlines.systemicRisk.label, 'G-SRI 21.5');
});
