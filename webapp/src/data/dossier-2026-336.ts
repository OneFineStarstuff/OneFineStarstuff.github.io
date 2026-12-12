import { SealedDossier } from '../types/gien';

// Sealed fixture: GIEN-DOSSIER-2026-336 (window 2026-12-01 09:00 UTC -> 2026-12-02 09:00 UTC).
// Source of truth: the daily dossier corpus (WP-133, PR #301, merged 2026-12-02 09:03:11Z);
// values must match the sealed dossier exactly.
export const DOSSIER_336: SealedDossier = {
  dossierId: 'GIEN-DOSSIER-2026-336',
  workPackage: 'WP-133 (PR #301, merged 2026-12-02 09:03:11Z)',
  window: '2026-12-01 09:00 UTC -> 2026-12-02 09:00 UTC (Wednesday: no DRILL scheduled; DRILL-055 Cobalt-Trellis week remains CLOSED with the reference mark confirmed at 3 m 08 s / 3 m 07 s; 8th full window under the confirmed mark; zk-STARK Stage C build day 35; compute governance BASELINE whole window)',
  merkleRoot: '0x7c3f19a8d2e64b05af18c97e3d05f4b26a81c9d0e47b3f62a58d9016ef43b7c2',
  artefacts: 26,
  signatures: [
    { algorithm: 'ML-DSA-87 (FIPS 204)', value: '0xd94b7f0e21a5c8367f0d4e92b6a1c35d80f2469ae7c15b3086d92f4a17c5e0b3' },
    { algorithm: 'Falcon-1024', value: '0x5a82c1f93d70b4e618a0f2c9d3b75e4016c8a92f54d7e1b306a9c4f82d15e7b6' },
    { algorithm: 'SLH-DSA (FIPS 205)', value: '0x2e69d841b0a7f53c96e2d1b48a7c05f39d1e6b2a48f0c7d935b1e8a6c4f27d90' }
  ],
  indices: [
    { key: 'S_sys', label: 'Systemic risk (S_sys)', value: '0.161', delta: '-0.001', band: 'GREEN', note: 'New epoch low.', evidenceId: 's_sys' },
    { key: 'G-SRI', label: 'Global systemic risk index', value: '24.4', delta: '-0.1', band: 'GREEN', note: 'New epoch low; 48th improving window of the last 49.', evidenceId: 'g_sri' },
    { key: 'C-SRI', label: 'Compliance-side risk', value: '14.8', delta: '-0.1', band: 'GREEN', note: 'Containment-side composite.', evidenceId: 'c_sri' },
    { key: 'G-SRI-VII', label: 'Phase VII readiness band', value: '27.0', delta: '-0.1', band: 'GREEN', note: 'Verification-and-integrity sub-index.', evidenceId: 'g_sri_vii' },
    { key: 'A-SRI', label: 'Alignment-side risk', value: '18.0', delta: '-0.1', band: 'GREEN', note: 'Alignment sub-index.', evidenceId: 'a_sri' },
    { key: 'P-SRI', label: 'Propagation risk', value: '13.3', delta: '-0.1', band: 'GREEN', note: 'Privacy sub-index.', evidenceId: 'p_sri' },
    { key: 'CGR-I', label: 'Constitutional-grade readiness', value: '17.8', delta: '-0.1', band: 'GREEN', note: 'Compute governance risk index.', evidenceId: 'cgr_i' },
    { key: 'CCR-I', label: 'Cryptographic governance readiness', value: '16.4', delta: '-0.1', band: 'GREEN', note: 'Constitutional compliance risk index.', evidenceId: 'ccr_i' },
    { key: 'p(doom)', label: 'Ensemble p(doom)', value: '0.06%', delta: '-0.01 pp', band: 'GREEN', note: 'New epoch low.', evidenceId: 'p_doom' },
    { key: 'p(doom)_kernel', label: 'Kernel density p(doom)', value: '0.05%', delta: '0.00 pp', band: 'GREEN', note: 'Epoch low held.', evidenceId: 'p_doom_kernel' },
    { key: 'DRIFT', label: 'Delta_drift', value: '0.0 sigma', delta: '0.0 sigma', band: 'GREEN', note: '35th consecutive centered window.', evidenceId: 'drift' },
    { key: 'OSCAL', label: 'Delta_OSCAL', value: '+0 controls (rev 1165)', delta: 'nominal', band: 'GREEN', note: 'Catalog rev 1165 steady-state, no control-dictionary deltas.', evidenceId: 'oscal_drift' },
    { key: 'QUOTE', label: 'Evidence quote age', value: '12 h max', delta: 'within floor', band: 'GREEN', note: 'Freshest sealed exhibit quote 12 h old; inside the 19 h bound.' }
  ],
  domains: [
    { id: '01', name: 'Constitutional Attestation', status: 'GREEN', note: '50th consecutive GREEN window.' },
    { id: '02', name: 'Containment Envelope', status: 'GREEN', note: 'Steady.' },
    { id: '03', name: 'Compute Governance', status: 'GREEN', note: 'BASELINE whole window; eighth consecutive drill-free window with zero ELEVATED excursions.' },
    { id: '04', name: 'Evidence & Sealing', status: 'GREEN', note: '26/26 artefacts sealed.' },
    { id: '05', name: 'Identity & Keys', status: 'GREEN', note: 'vkFMv3 fleet rotation steady; no rotation debt outstanding.' },
    { id: '06', name: 'Model Provenance', status: 'GREEN', note: 'zkML records held (99.5%, p99 3.4 s).' },
    { id: '07', name: 'Data & Retrieval Integrity', status: 'GREEN', note: 'Bit-identical replay discipline in force.' },
    { id: '08', name: 'Cross-Border Custody', status: 'GREEN', note: 'Steady.' },
    { id: '09', name: 'Market Conduct & Fairness', status: 'GREEN', note: 'DI 0.928 compliant.' },
    { id: '10', name: 'Long-Horizon Stewardship', status: 'GREEN', note: 'Omega-GAR steady.' }
  ],
  drills: [
    { name: 'CONFIRMED-MARK STEADY STATE (no DRILL this window)', outcome: 'BASELINE', note: 'No DRILL executed (Wednesday normal cadence); DRILL-055 week remains CLOSED; all Panel 13-15 replays executed against the confirmed 3 m 08 s / 3 m 07 s band (8th window under the confirmed mark).' },
    { name: 'REPLAY-RB-2026-336', outcome: 'BIT-IDENTICAL', note: 'Panels 13-15 replay determinism 1,507 checks, 100% bit-identical; ASA drift +0.01 sigma contained; kill-switch heartbeats 5/5 nominal (median 1.6 s).' }
  ],
  regimes: [
    'EU AI Act (incl. Digital Omnibus (EU) 2026/1744 deferral tracking)', 'NIST AI RMF 1.0 / AI 600-1 (GenAI profile)', 'ISO/IEC 42001 (AIMS)',
    'Basel III/IV', 'SR 11-7', 'SR 26-2', 'DORA', 'NIS2', 'GDPR', 'MAS/HKMA FEAT', 'FCA SMCR & Consumer Duty',
    'HKMA Fintech 2030 AI2', 'SEC Rule 17a-4', 'FCRA/ECOA', 'ICGC/GASO', 'Interstellar AI Governance Accord', 'Galactic Treaty Framework'
  ],
  continuityProtocols: 'CP-001..CP-010 all GREEN (49th consecutive window)',
  alertLevel: 'GREEN (EL-1); compute governance BASELINE throughout the window',
  omegaGar: { cesi: '0.561', ucsi: '0.731', uci: '0.757', cds: '0.103', infinityPillar: '99%' }
};
