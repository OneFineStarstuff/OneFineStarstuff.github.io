import { SealedDossier } from '../types/gien';

// Sealed fixture: GIEN-DOSSIER-2026-342 (window 2026-12-07 09:00 UTC -> 2026-12-08 09:00 UTC).
// Source of truth: the daily dossier corpus (WP-160, PR #342, merged 2026-12-08 09:11:39Z);
// values must match the sealed dossier exactly.
export const DOSSIER_342: SealedDossier = {
  dossierId: 'GIEN-DOSSIER-2026-342',
  workPackage: 'WP-160 (PR #342, merged 2026-12-08 09:11:39Z)',
  window: '2026-12-07 09:00 UTC -> 2026-12-08 09:00 UTC (Tuesday: college votes 5/5; no DRILL scheduled; DRILL-055 Cobalt-Trellis week remains CLOSED with the reference mark confirmed at 3 m 08 s / 3 m 07 s; 15th full window under the confirmed mark; zk-STARK Stage C build day 41; compute governance BASELINE whole window)',
  merkleRoot: '0x978e5a41cb47219f5ae7f244cfe08f176f347be4a47a6b36f5773006e66a8e51',
  artefacts: 26,
  signatures: [
    { algorithm: 'ML-DSA-87 (FIPS 204)', value: '0xe6b5e5d2b188ebe0e5f25844b24ffed7209ea12e6bc359c94d19e9befdf2d3e0' },
    { algorithm: 'Falcon-1024', value: '0x886d4e1215e54a082fa7e19aa6bb3e998a6cf4fb263510b3c576947d7136fc07' },
    { algorithm: 'SLH-DSA (FIPS 205)', value: '0xaad42c41b483a9b5101c9d5633df8c03179309d6350a20688e0f079a2e36c10b' }
  ],
  indices: [
    { key: 'S_sys', label: 'Systemic risk (S_sys)', value: '0.155', delta: '-0.001', band: 'GREEN', note: 'New epoch low.', evidenceId: 's_sys' },
    { key: 'G-SRI', label: 'Global systemic risk index', value: '23.8', delta: '-0.1', band: 'GREEN', note: 'New epoch low; 54th improving window of the last 55.', evidenceId: 'g_sri' },
    { key: 'C-SRI', label: 'Compliance-side risk', value: '14.2', delta: '-0.1', band: 'GREEN', note: 'Containment-side composite.', evidenceId: 'c_sri' },
    { key: 'G-SRI-VII', label: 'Phase VII readiness band', value: '26.4', delta: '-0.1', band: 'GREEN', note: 'Verification-and-integrity sub-index.', evidenceId: 'g_sri_vii' },
    { key: 'A-SRI', label: 'Alignment-side risk', value: '17.4', delta: '-0.1', band: 'GREEN', note: 'Alignment sub-index.', evidenceId: 'a_sri' },
    { key: 'P-SRI', label: 'Propagation risk', value: '12.7', delta: '-0.1', band: 'GREEN', note: 'Privacy sub-index.', evidenceId: 'p_sri' },
    { key: 'CGR-I', label: 'Constitutional-grade readiness', value: '17.2', delta: '-0.1', band: 'GREEN', note: 'Compute governance risk index.', evidenceId: 'cgr_i' },
    { key: 'CCR-I', label: 'Cryptographic governance readiness', value: '15.8', delta: '-0.1', band: 'GREEN', note: 'Constitutional compliance risk index.', evidenceId: 'ccr_i' },
    { key: 'p(doom)', label: 'Ensemble p(doom)', value: '0.05%', delta: 'HELD', band: 'GREEN', note: 'Held at the 0.05% kernel floor (floor reached in dossier-337; no further decrement claimed).', evidenceId: 'p_doom' },
    { key: 'p(doom)_kernel', label: 'Kernel density p(doom)', value: '0.05%', delta: '0.00 pp', band: 'GREEN', note: 'Kernel floor steady.', evidenceId: 'p_doom_kernel' },
    { key: 'DRIFT', label: 'Delta_drift', value: '0.0 sigma', delta: '0.0 sigma', band: 'GREEN', note: '41st consecutive centered window.', evidenceId: 'drift' },
    { key: 'OSCAL', label: 'Delta_OSCAL', value: '+0 controls (rev 1165)', delta: 'nominal', band: 'GREEN', note: 'Catalog rev 1165 steady-state, no control-dictionary deltas.', evidenceId: 'oscal_drift' },
    { key: 'QUOTE', label: 'Evidence quote age', value: '12 h max', delta: 'within floor', band: 'GREEN', note: 'Freshest sealed exhibit quote 12 h old; inside the 19 h bound.' }
  ],
  domains: [
    { id: '01', name: 'Constitutional Attestation', status: 'GREEN', note: '56th consecutive GREEN window; TLA+ rev 1203 (73/73).' },
    { id: '02', name: 'Containment Envelope', status: 'GREEN', note: 'Steady.' },
    { id: '03', name: 'Compute Governance', status: 'GREEN', note: 'BASELINE whole window; 14th consecutive drill-free window with zero ELEVATED excursions.' },
    { id: '04', name: 'Evidence & Sealing', status: 'GREEN', note: '26/26 artefacts sealed.' },
    { id: '05', name: 'Identity & Keys', status: 'GREEN', note: 'vkFMv3 fleet steady; vkFMv3 -> vkFMv4 rotation remains a CLASS_1 draft (lever L-Q2027-Q2-01, PROPOSED).' },
    { id: '06', name: 'Model Provenance', status: 'GREEN', note: 'zkML records held (99.5%, p99 3.4 s); TEE 52/52 at 99.7% (24th window >= 99.6%); ZTAI-02 55th closed window at 100%.' },
    { id: '07', name: 'Data & Retrieval Integrity', status: 'GREEN', note: 'Bit-identical replay discipline in force (REPLAY-RB-2026-342).' },
    { id: '08', name: 'Cross-Border Custody', status: 'GREEN', note: 'Steady.' },
    { id: '09', name: 'Market Conduct & Fairness', status: 'GREEN', note: 'DI 0.934 compliant (60th consecutive window >= 0.800).' },
    { id: '10', name: 'Long-Horizon Stewardship', status: 'GREEN', note: 'Omega-GAR steady; Infinity Pillar 99% held.' }
  ],
  drills: [
    { name: 'CONFIRMED-MARK STEADY STATE (no DRILL this window)', outcome: 'BASELINE', note: 'No DRILL executed (Tuesday normal cadence); DRILL-055 week remains CLOSED; all Panel 13-15 replays executed against the confirmed 3 m 08 s / 3 m 07 s band (15th window under the confirmed mark).' },
    { name: 'REPLAY-RB-2026-342', outcome: 'BIT-IDENTICAL', note: 'Panels 13-15 replay determinism 1,525 checks, 100% bit-identical; ASA drift +0.01 sigma contained; kill-switch heartbeats 5/5 nominal (median 1.6 s).' }
  ],
  regimes: [
    'EU AI Act (incl. Digital Omnibus (EU) 2026/1744 deferral tracking)', 'NIST AI RMF 1.0 / AI 600-1 (GenAI profile)', 'ISO/IEC 42001 (AIMS)',
    'Basel III/IV', 'SR 11-7', 'SR 26-2', 'DORA', 'NIS2', 'GDPR', 'MAS/HKMA FEAT', 'FCA SMCR & Consumer Duty',
    'HKMA Fintech 2030 AI2', 'SEC Rule 17a-4', 'FCRA/ECOA', 'ICGC/GASO', 'Interstellar AI Governance Accord', 'Galactic Treaty Framework'
  ],
  continuityProtocols: 'CP-001..CP-010 all GREEN (55th consecutive window)',
  alertLevel: 'GREEN (EL-1); compute governance BASELINE throughout the window',
  omegaGar: { cesi: '0.568', ucsi: '0.738', uci: '0.764', cds: '0.096', infinityPillar: '99%' }
};
