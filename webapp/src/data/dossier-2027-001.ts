import { SealedDossier, DossierHeadlines, DossierProvenance } from '../types/gien';

// Sealed fixture: GIEN-DOSSIER-2027-001
// Source: GIEN_Daily_Dossier_2027-01-01.md (WP-220, PR #446, merged 2027-01-01 09:33:00Z).
// Filed at or after the 09:00 UTC window close. Friday normal edition.
// All values are simulated governance fixtures, not live telemetry or evidence.
// ML-DSA is labeled FIPS 204, per the standing WP-193 corrigendum.
export const DOSSIER_2027_001: SealedDossier = {
  dossierId: 'GIEN-DOSSIER-2027-001',
  workPackage: 'WP-220 (PR #446, merged 2027-01-01 09:33Z)',
  window: '2026-12-31 09:00 UTC -> 2027-01-01 09:00 UTC (Friday normal; no DRILL; DRILL-055 week remains CLOSED; 37th window under the confirmed 3 m 08 s / 3 m 07 s mark; Stage C build day 65)',
  merkleRoot: '0xfdbcf0980b979f83c6c56fa071d5ae0c2158d13ae27c3f16374061e5e32eb953',
  artefacts: 26,
  signatures: [
    { algorithm: 'ML-DSA-87 (FIPS 204)', value: '0xe6f656182543bc093a0ba7753a4329755a32391ff5c815ccc56c43f559b9d9ae' },
    { algorithm: 'Falcon-1024', value: '0xbee77b80a75b3d2e870466f9edc125f52166bb24ce87ce8def3f70684c85c90b' },
    { algorithm: 'SLH-DSA (FIPS 205)', value: '0xcde0812941012d9bad2ebabf27cee8a92942448414b240df212f3975e2c05d32' }
  ],
  indices: [
    { key: 'S_sys', label: 'Systemic risk (S_sys)', value: '0.132', delta: '-0.001', band: 'GREEN', note: 'New epoch low.', evidenceId: 's_sys' },
    { key: 'G-SRI', label: 'Global systemic risk index', value: '21.5', delta: '-0.1', band: 'GREEN', note: 'New epoch low; 77th improving window of the last 78.', evidenceId: 'g_sri' },
    { key: 'C-SRI', label: 'Compliance-side risk', value: '11.9', delta: '-0.1', band: 'GREEN', note: 'Compliance sub-index.', evidenceId: 'c_sri' },
    { key: 'G-SRI-VII', label: 'Phase VII readiness band', value: '24.1', delta: '-0.1', band: 'GREEN', note: 'Phase VII readiness band.', evidenceId: 'g_sri_vii' },
    { key: 'A-SRI', label: 'Alignment-side risk', value: '15.1', delta: '-0.1', band: 'GREEN', note: 'Alignment sub-index.', evidenceId: 'a_sri' },
    { key: 'P-SRI', label: 'Propagation risk', value: '10.4', delta: '-0.1', band: 'GREEN', note: 'Propagation sub-index.', evidenceId: 'p_sri' },
    { key: 'CGR-I', label: 'Constitutional-grade readiness', value: '14.9', delta: '-0.1', band: 'GREEN', note: 'Compute governance risk index.', evidenceId: 'cgr_i' },
    { key: 'CCR-I', label: 'Cryptographic governance readiness', value: '13.5', delta: '-0.1', band: 'GREEN', note: 'Cryptographic governance risk index.', evidenceId: 'ccr_i' },
    { key: 'p(doom)', label: 'Ensemble p(doom)', value: '0.05%', delta: 'HELD', band: 'GREEN', note: 'Held at the simulated 0.05% kernel floor.', evidenceId: 'p_doom' },
    { key: 'p(doom)_kernel', label: 'Kernel density p(doom)', value: '0.05%', delta: '0.00 pp', band: 'GREEN', note: 'Kernel floor steady.', evidenceId: 'p_doom_kernel' },
    { key: 'DRIFT', label: 'Delta_drift', value: '0.0 sigma', delta: '0.0 sigma', band: 'GREEN', note: '64th consecutive centered window.', evidenceId: 'drift' },
    { key: 'OSCAL', label: 'Delta_OSCAL', value: '+0 controls (rev 1165)', delta: 'nominal', band: 'GREEN', note: 'No control-dictionary delta.', evidenceId: 'oscal_drift' },
    { key: 'QUOTE', label: 'Evidence quote age', value: '12 h max', delta: 'within floor', band: 'GREEN', note: 'Fixture states an exhibit quote age of 12 h.' }
  ],
  domains: [
    { id: '01', name: 'Constitutional Attestation', status: 'GREEN', note: 'TLA+ rev 1223 (93/93, +1 Friday steady-state operating invariant). Included in the 79th all-GREEN domain window.' },
    { id: '02', name: 'Containment Envelope', status: 'GREEN', note: 'Included in the 79th all-GREEN domain window.' },
    { id: '03', name: 'Compute Governance', status: 'GREEN', note: 'BASELINE whole window; 36th consecutive drill-free window with zero ELEVATED excursions.' },
    { id: '04', name: 'Evidence & Sealing', status: 'GREEN', note: '26/26 artefacts sealed. Chain-linked to dossier-365 root 0x3a91f7c2d05e8b46a17d3c9fe82b4560d71a3e8c9f42b706d5e81a3c2f94b617.' },
    { id: '05', name: 'Identity & Keys', status: 'GREEN', note: 'vkFM key rotation nominal. Included in the 79th all-GREEN domain window.' },
    { id: '06', name: 'Model Provenance', status: 'GREEN', note: 'zkML held (99.5%, p99 3.4 s); TEE 52/52 at 99.7% (47th window at or above 99.6%); ZTAI-02 78th closed window at 100%.' },
    { id: '07', name: 'Data & Retrieval Integrity', status: 'GREEN', note: 'Bit-identical replay (REPLAY-RB-2027-001, 1,594 checks).' },
    { id: '08', name: 'Cross-Border Custody', status: 'GREEN', note: 'Included in the 79th all-GREEN domain window.' },
    { id: '09', name: 'Market Conduct & Fairness', status: 'GREEN', note: 'DI 0.954 (fresh Friday sampling, 79th compliant window, at or above 0.800).' },
    { id: '10', name: 'Long-Horizon Stewardship', status: 'GREEN', note: 'CP-001..CP-010 all GREEN (78th consecutive window). SGR-031 closed at 99.6%; SGR-032 scoping opened.' }
  ],
  drills: [
    { name: 'FRIDAY NORMAL (no DRILL this window)', outcome: 'BASELINE', note: 'College votes 5/5. N-103 closed at 99.6%; N-104 opened at 09:15 UTC. No DRILL (Friday cadence). DRILL-055 week remains CLOSED. 37th window under the confirmed 3 m 08 s / 3 m 07 s reference mark.' },
    { name: 'REPLAY-RB-2027-001', outcome: 'BIT-IDENTICAL', note: 'Panels 13-15 replay determinism 1,594 checks, 100% bit-identical (37th window under the confirmed mark); ASA drift +0.01 sigma contained; kill-switch heartbeats 5/5 nominal (median 1.6 s).' }
  ],
  regimes: [
    'EU AI Act', 'NIST AI RMF 1.0 / AI 600-1', 'ISO/IEC 42001', 'DORA', 'NIS2',
    'GDPR', 'CRA', 'eIDAS 2.0', 'Basel III/IV', 'SR 11-7', 'SR 26-2',
    'MAS/HKMA FEAT', 'FCA SMCR & Consumer Duty', 'SEC Rule 17a-4'
  ],
  continuityProtocols: 'CP-001..CP-010 all GREEN (78th consecutive window)',
  alertLevel: 'GREEN (EL-1); BASELINE whole window',
  omegaGar: { cesi: '0.591', ucsi: '0.761', uci: '0.787', cds: '0.073', infinityPillar: '99%' }
};

/**
 * Dashboard headline values, transcribed from GIEN_Daily_Dossier_2027-01-01.md
 * (window 2026-12-31 09:00 UTC -> 2027-01-01 09:00 UTC). Pages must render
 * these from the fixture instead of hard-coding numbers from older dossiers.
 */
export const DOSSIER_2027_001_HEADLINES: DossierHeadlines = {
  systemicRisk: {
    label: 'G-SRI ' + DOSSIER_2027_001.indices[1].value,
    detail: '77th improving window of the last 78 (simulated); S_sys ' + DOSSIER_2027_001.indices[0].value + '.'
  },
  attestation: {
    label: 'TEE 52/52',
    detail: 'Simulated attestation density 99.7% (47th window at or above 99.6%); ZTAI-02 78th closed window at 100%.'
  },
  zkml: {
    label: '99.5%',
    detail: 'Simulated zkML health; p99 3.4 s; DI 0.954 >= 0.800 floor (79th compliant, fresh Friday sample); Stage C build day 65.'
  }
};

/** Provenance shown on every dashboard card: static fixture, not live telemetry. */
export const DOSSIER_2027_001_PROVENANCE: DossierProvenance = {
  source: 'GIEN_Daily_Dossier_2027-01-01.md',
  dossierId: DOSSIER_2027_001.dossierId,
  window: DOSSIER_2027_001.window,
  synthetic: true,
  label: 'SIMULATED FIXTURE - NOT LIVE TELEMETRY'
};
