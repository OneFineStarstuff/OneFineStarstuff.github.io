import { SealedDossier, DossierHeadlines, DossierProvenance } from '../types/gien';

// Sealed fixture: GIEN-DOSSIER-2027-002
// Source: GIEN_Daily_Dossier_2027-01-02.md (WP-222, PR #456, merged 2027-01-02 09:48:54Z).
// Filed at or after the 09:00 UTC window close. Saturday weekly-aggregation edition.
// All values are simulated governance fixtures, not live telemetry or evidence.
// ML-DSA is labeled FIPS 204, per the standing WP-193 corrigendum.
// S_sys honesty: the sealed checklist prints 0.131 and delta -0.1. The step from
// the sealed Friday value 0.132 is -0.001. The printed delta is not used as the series step.
// Sub-indices other than G-SRI and S_sys were not restated. Friday sealed values are retained
// and marked not restated. They are not new Saturday observations.
export const DOSSIER_2027_002: SealedDossier = {
  dossierId: 'GIEN-DOSSIER-2027-002',
  workPackage: 'WP-222 (PR #456, merged 2027-01-02 09:48:54Z)',
  window: '2027-01-01 09:00 UTC -> 2027-01-02 09:00 UTC (Saturday weekly aggregation; no DRILL; college votes HELD; DRILL-055 week remains CLOSED; Stage C build day 66)',
  merkleRoot: '0x4b633aff56eba293107074efe17a297d407139c3d6ed1b5afb65599a3752791a',
  artefacts: 26,
  signatures: [
    { algorithm: 'ML-DSA-87 (FIPS 204)', value: '0xa3a15d50af429ce307acf20a4046f60de5aa01965d4dbb1b2f9a8c25d428fb1c' },
    { algorithm: 'Falcon-1024', value: '0x0f49d860211cdec7e1ec3fe6b93062462e72f05fbb3861a8e6fa2dba2832dcfd' },
    { algorithm: 'SLH-DSA (FIPS 205)', value: '0x6cf06380a3f610abbc2c6cd2211ade7e784ae01719320825ae6bdf4f8d4cbcde' }
  ],
  indices: [
    { key: 'S_sys', label: 'Systemic risk (S_sys)', value: '0.131', delta: '-0.001', band: 'GREEN', note: 'Sealed value 0.131. The sealed checklist prints delta -0.1, which is not the step from sealed dossier-001 (0.132). Series uses the sealed values.', evidenceId: 's_sys' },
    { key: 'G-SRI', label: 'Global systemic risk index', value: '21.4', delta: '-0.1', band: 'GREEN', note: 'New epoch low; 78th improving window of the last 79.', evidenceId: 'g_sri' },
    { key: 'C-SRI', label: 'Compliance-side risk', value: '11.9', delta: 'not restated', band: 'GREEN', note: 'Not restated in the Saturday file. Friday sealed value retained, not a new observation.', evidenceId: 'c_sri' },
    { key: 'G-SRI-VII', label: 'Phase VII readiness band', value: '24.1', delta: 'not restated', band: 'GREEN', note: 'Not restated in the Saturday file. Friday sealed value retained, not a new observation.', evidenceId: 'g_sri_vii' },
    { key: 'A-SRI', label: 'Alignment-side risk', value: '15.1', delta: 'not restated', band: 'GREEN', note: 'Not restated in the Saturday file. Friday sealed value retained, not a new observation.', evidenceId: 'a_sri' },
    { key: 'P-SRI', label: 'Propagation risk', value: '10.4', delta: 'not restated', band: 'GREEN', note: 'Not restated in the Saturday file. Friday sealed value retained, not a new observation.', evidenceId: 'p_sri' },
    { key: 'CGR-I', label: 'Constitutional-grade readiness', value: '14.9', delta: 'not restated', band: 'GREEN', note: 'Not restated in the Saturday file. Friday sealed value retained, not a new observation.', evidenceId: 'cgr_i' },
    { key: 'CCR-I', label: 'Cryptographic governance readiness', value: '13.5', delta: 'not restated', band: 'GREEN', note: 'Not restated in the Saturday file. Friday sealed value retained, not a new observation.', evidenceId: 'ccr_i' },
    { key: 'p(doom)', label: 'Ensemble p(doom)', value: '0.05%', delta: 'HELD', band: 'GREEN', note: 'Held at the simulated 0.05% kernel floor.', evidenceId: 'p_doom' },
    { key: 'p(doom)_kernel', label: 'Kernel density p(doom)', value: '0.05%', delta: '0.00 pp', band: 'GREEN', note: 'Kernel floor steady. Restated as held.', evidenceId: 'p_doom_kernel' },
    { key: 'DRIFT', label: 'Delta_drift', value: '0.0 sigma', delta: '0.0 sigma', band: 'GREEN', note: '65th consecutive centered window.', evidenceId: 'drift' },
    { key: 'OSCAL', label: 'Delta_OSCAL', value: '+0 controls (rev 1165)', delta: 'nominal', band: 'GREEN', note: 'No control-dictionary delta. Crosswalk remains OSCAL 1.1.2, not 1.2.3.', evidenceId: 'oscal_drift' },
    { key: 'QUOTE', label: 'Evidence quote age', value: '12 h max', delta: 'within floor', band: 'GREEN', note: 'Fixture states an exhibit quote age of 12 h at seal.' }
  ],
  domains: [
    { id: '01', name: 'Constitutional Attestation', status: 'GREEN', note: 'TLA+ rev 1224 (94/94). Included in the 80th all-GREEN domain window. SGR-031 remains closed at 99.6%; SGR-032 scoping opened.' },
    { id: '02', name: 'Containment Envelope', status: 'GREEN', note: 'Included in the 80th all-GREEN domain window.' },
    { id: '03', name: 'Compute Governance', status: 'GREEN', note: 'BASELINE whole window; 37th consecutive drill-free window with zero ELEVATED excursions. College votes HELD.' },
    { id: '04', name: 'Evidence & Sealing', status: 'GREEN', note: '26/26 artefacts sealed. Chain-linked to dossier-001 root 0xfdbcf0980b979f83c6c56fa071d5ae0c2158d13ae27c3f16374061e5e32eb953.' },
    { id: '05', name: 'Identity & Keys', status: 'GREEN', note: 'Included in the 80th all-GREEN domain window. No new key-rotation fact was restated.' },
    { id: '06', name: 'Model Provenance', status: 'GREEN', note: 'zkML held (99.5%, p99 3.4 s); TEE 52/52 at 99.7%; ZTAI-02 79th closed window at 100%. The file does not restate a new consecutive TEE-window count.' },
    { id: '07', name: 'Data & Retrieval Integrity', status: 'GREEN', note: 'Bit-identical replay (REPLAY-RB-2027-002, 1,597 checks, 38th window under the confirmed mark).' },
    { id: '08', name: 'Cross-Border Custody', status: 'GREEN', note: 'Included in the 80th all-GREEN domain window. Not separately restated.' },
    { id: '09', name: 'Market Conduct & Fairness', status: 'GREEN', note: 'DI 0.955 (80th compliant window, at or above 0.800).' },
    { id: '10', name: 'Long-Horizon Stewardship', status: 'GREEN', note: 'CP-001..CP-010 all GREEN (79th consecutive window).' }
  ],
  drills: [
    { name: 'SATURDAY WEEKLY AGGREGATION (no DRILL)', outcome: 'BASELINE', note: 'No DRILL (Saturday cadence). DRILL-055 week remains CLOSED. College votes HELD. N-103 remains closed at 99.6%; N-104 remains open. 38th window under the confirmed 3 m 08 s / 3 m 07 s reference mark.' },
    { name: 'REPLAY-RB-2027-002', outcome: 'BIT-IDENTICAL', note: 'Panels 13-15 replay determinism 1,597 checks, 100% bit-identical; ASA drift +0.01 sigma contained; kill-switch heartbeats 5/5 nominal (median 1.6 s).' }
  ],
  regimes: [
    'EU AI Act', 'NIST AI RMF 1.0 / AI 600-1', 'ISO/IEC 42001', 'DORA', 'NIS2',
    'GDPR', 'CRA', 'eIDAS 2.0', 'Basel III/IV', 'SR 11-7', 'SR 26-2',
    'MAS/HKMA FEAT', 'FCA SMCR & Consumer Duty', 'SEC Rule 17a-4'
  ],
  continuityProtocols: 'CP-001..CP-010 all GREEN (79th consecutive window)',
  alertLevel: 'GREEN (EL-1); BASELINE whole window',
  omegaGar: { cesi: '0.592', ucsi: '0.762', uci: '0.788', cds: '0.072', infinityPillar: '99%' }
};

export const DOSSIER_2027_002_HEADLINES: DossierHeadlines = {
  systemicRisk: {
    label: 'G-SRI ' + DOSSIER_2027_002.indices[1].value,
    detail: '78th improving window of the last 79 (simulated); S_sys ' + DOSSIER_2027_002.indices[0].value + '.'
  },
  attestation: {
    label: 'TEE 52/52',
    detail: 'Simulated attestation density 99.7%; ZTAI-02 79th closed window at 100%. No new consecutive-window count was sealed.'
  },
  zkml: {
    label: '99.5%',
    detail: 'Simulated zkML health; p99 3.4 s; DI 0.955 (80th compliant); Stage C build day 66.'
  }
};

export const DOSSIER_2027_002_PROVENANCE: DossierProvenance = {
  source: 'GIEN_Daily_Dossier_2027-01-02.md',
  dossierId: DOSSIER_2027_002.dossierId,
  window: DOSSIER_2027_002.window,
  synthetic: true,
  label: 'SIMULATED FIXTURE - NOT LIVE TELEMETRY'
};
