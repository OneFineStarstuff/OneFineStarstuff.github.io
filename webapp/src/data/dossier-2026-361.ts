import { SealedDossier } from '../types/gien';

// Sealed fixture: GIEN-DOSSIER-2026-361 (window 2026-12-26 09:00 UTC -> 2026-12-27 09:00 UTC).
// Source of truth: GIEN_Daily_Dossier_2026-12-27.md (WP-208, PR #423, merged 2026-12-27 09:52:10Z).
// Saturday GIEN-DOSSIER-2026-360 (WP-203, PR #420, merged 2026-12-26 09:41:26Z) is in the evidence series.
// That Saturday file says Friday dossier-359 was unobserved and repeats the Friday index values.
// Both sealed files stay in the series. The Sunday file is not an interpolation.
// Values match the sealed Sunday dossier. Simulated governance figures, not live telemetry.
// ML-DSA is labeled FIPS 204, per the standing WP-193 corrigendum. The dossier text itself says "primary".
export const DOSSIER_361: SealedDossier = {
  dossierId: 'GIEN-DOSSIER-2026-361',
  workPackage: 'WP-208 (PR #423, merged 2026-12-27 09:52:10Z)',
  window: '2026-12-26 09:00 UTC -> 2026-12-27 09:00 UTC (Sunday light-cycle: replay re-verification only; no DRILL; no college votes; DRILL-055 week remains CLOSED; 32nd window under the confirmed 3 m 08 s / 3 m 07 s mark; zk-STARK Stage C build day 60; compute governance BASELINE whole window)',
  merkleRoot: '0x2bf65ac3dd7c27ea7a144dc020c3e6e48fa866c8ada710d2ab584eb175745539',
  artefacts: 26,
  signatures: [
    { algorithm: 'ML-DSA-87 (FIPS 204)', value: '0x54f27d9e727ad1bbbecbd0040cb9af71135abffb99d78bd841d0651256dc032f' },
    { algorithm: 'Falcon-1024', value: '0xca01633c7e47750d1063824d940e4de5d0c2e9d73c74e809dd57946d9a6f0828' },
    { algorithm: 'SLH-DSA (FIPS 205)', value: '0xa151d46b9f4091d05f3c932819195e141ad2528789a604a8cb3ddefe479b2505' }
  ],
  indices: [
    { key: 'S_sys', label: 'Systemic risk (S_sys)', value: '0.137', delta: '-0.001', band: 'GREEN', note: 'New epoch low.', evidenceId: 's_sys' },
    { key: 'G-SRI', label: 'Global systemic risk index', value: '22.0', delta: '-0.1', band: 'GREEN', note: 'New epoch low; 72nd improving window of the last 73.', evidenceId: 'g_sri' },
    { key: 'C-SRI', label: 'Compliance-side risk', value: '12.4', delta: '-0.1', band: 'GREEN', note: 'Containment-side composite.', evidenceId: 'c_sri' },
    { key: 'G-SRI-VII', label: 'Phase VII readiness band', value: '24.6', delta: '-0.1', band: 'GREEN', note: 'Verification-and-integrity sub-index. Volatility band stable.', evidenceId: 'g_sri_vii' },
    { key: 'A-SRI', label: 'Alignment-side risk', value: '15.6', delta: '-0.1', band: 'GREEN', note: 'Alignment sub-index.', evidenceId: 'a_sri' },
    { key: 'P-SRI', label: 'Propagation risk', value: '10.9', delta: '-0.1', band: 'GREEN', note: 'Privacy sub-index.', evidenceId: 'p_sri' },
    { key: 'CGR-I', label: 'Constitutional-grade readiness', value: '15.4', delta: '-0.1', band: 'GREEN', note: 'Compute governance risk index.', evidenceId: 'cgr_i' },
    { key: 'CCR-I', label: 'Cryptographic governance readiness', value: '14.0', delta: '-0.1', band: 'GREEN', note: 'Constitutional compliance risk index.', evidenceId: 'ccr_i' },
    { key: 'p(doom)', label: 'Ensemble p(doom)', value: '0.05%', delta: 'HELD', band: 'GREEN', note: 'Held at the 0.05% kernel floor (floor reached in dossier-337; no further decrement claimed).', evidenceId: 'p_doom' },
    { key: 'p(doom)_kernel', label: 'Kernel density p(doom)', value: '0.05%', delta: '0.00 pp', band: 'GREEN', note: 'Kernel floor steady.', evidenceId: 'p_doom_kernel' },
    { key: 'DRIFT', label: 'Delta_drift', value: '0.0 sigma', delta: '0.0 sigma', band: 'GREEN', note: '59th consecutive centered window.', evidenceId: 'drift' },
    { key: 'OSCAL', label: 'Delta_OSCAL', value: '+0 controls (rev 1165)', delta: 'nominal', band: 'GREEN', note: 'Catalog rev 1165 steady-state, no control-dictionary deltas.', evidenceId: 'oscal_drift' },
    { key: 'QUOTE', label: 'Evidence quote age', value: '12 h max', delta: 'within floor', band: 'GREEN', note: 'Freshest sealed exhibit quote 12 h old; inside the 19 h bound.' }
  ],
  domains: [
    { id: '01', name: 'Constitutional Attestation', status: 'GREEN', note: '74th consecutive GREEN window; TLA+ rev 1218 held (88/88, no new Sunday invariant).' },
    { id: '02', name: 'Containment Envelope', status: 'GREEN', note: 'Included in the 74th all-GREEN domain window.' },
    { id: '03', name: 'Compute Governance', status: 'GREEN', note: 'BASELINE whole window; 32nd consecutive drill-free window with zero ELEVATED excursions.' },
    { id: '04', name: 'Evidence & Sealing', status: 'GREEN', note: '26/26 artefacts sealed. Chain-linked to dossier-360 root 0x45c335fe6e4d64946f4d66276c4d616e2a063ffdc6d6274dc5d625bac0d61ddb.' },
    { id: '05', name: 'Identity & Keys', status: 'GREEN', note: 'vkFM key rotation steady.' },
    { id: '06', name: 'Model Provenance', status: 'GREEN', note: 'zkML records held (99.5%, p99 3.4 s); TEE 52/52 at 99.7% (42nd window at or above 99.6%); ZTAI-02 73rd closed window at 100%.' },
    { id: '07', name: 'Data & Retrieval Integrity', status: 'GREEN', note: 'Bit-identical replay discipline in force (REPLAY-RB-2026-361).' },
    { id: '08', name: 'Cross-Border Custody', status: 'GREEN', note: 'Included in the 74th all-GREEN domain window.' },
    { id: '09', name: 'Market Conduct & Fairness', status: 'GREEN', note: 'DI 0.949 held (light-cycle re-verification, no new Sunday sampling, at or above 0.800).' },
    { id: '10', name: 'Long-Horizon Stewardship', status: 'GREEN', note: 'Omega-GAR restated; Infinity Pillar 99% held.' }
  ],
  drills: [
    { name: 'LIGHT-CYCLE STEADY STATE (no DRILL this window)', outcome: 'BASELINE', note: 'No DRILL and no college votes (Sunday light-cycle). DRILL-055 week remains CLOSED. Voting state HELD (N-98 closed at 99.6%; N-99 remains open). 32nd window under the confirmed 3 m 08 s / 3 m 07 s reference mark.' },
    { name: 'REPLAY-RB-2026-361', outcome: 'BIT-IDENTICAL', note: 'Panels 13-15 replay determinism 1,579 checks, 100% bit-identical (32nd window under the confirmed mark); ASA drift +0.01 sigma contained; kill-switch heartbeats 5/5 nominal (median 1.6 s).' }
  ],
  regimes: [
    'EU AI Act (incl. Digital Omnibus (EU) 2026/1744 deferral tracking)', 'NIST AI RMF 1.0 / AI 600-1 (GenAI profile)', 'ISO/IEC 42001 (AIMS)',
    'Basel III/IV', 'SR 11-7', 'SR 26-2', 'DORA', 'NIS2', 'GDPR', 'MAS/HKMA FEAT', 'FCA SMCR & Consumer Duty',
    'HKMA Fintech 2030 AI2', 'SEC Rule 17a-4', 'FCRA/ECOA', 'ICGC/GASO', 'Interstellar AI Governance Accord', 'Galactic Treaty Framework'
  ],
  continuityProtocols: 'CP-001..CP-010 all GREEN (73rd consecutive window)',
  alertLevel: 'GREEN (EL-1); compute governance BASELINE throughout the window',
  omegaGar: { cesi: '0.586', ucsi: '0.756', uci: '0.782', cds: '0.078', infinityPillar: '99%' }
};
