import { SealedDossier } from '../types/gien';

// Sealed fixture: GIEN-DOSSIER-2026-362 (window 2026-12-27 09:00 UTC -> 2026-12-28 09:00 UTC).
// Source of truth: GIEN_Daily_Dossier_2026-12-28.md (WP-209, PR #428, merged 2026-12-28 09:19:26Z).
// Filed at or after the 09:00 UTC window close. Monday normal edition.
// Values match the sealed Monday dossier. Simulated governance figures, not live telemetry.
// ML-DSA is labeled FIPS 204, per the standing WP-193 corrigendum. The dossier text itself says "primary".
export const DOSSIER_362: SealedDossier = {
  dossierId: 'GIEN-DOSSIER-2026-362',
  workPackage: 'WP-209 (PR #428, merged 2026-12-28 09:19:26Z)',
  window: '2026-12-27 09:00 UTC -> 2026-12-28 09:00 UTC (Monday normal: college votes resumed 5/5; N-99 closed 99.6%; N-100 opened; no DRILL; DRILL-055 week remains CLOSED; 33rd window under the confirmed 3 m 08 s / 3 m 07 s mark; zk-STARK Stage C build day 61; compute governance BASELINE whole window)',
  merkleRoot: '0x58ef5cdaaae1849050cb1920bf5046e9858f1cea6c24619fa756c03d33fc402b',
  artefacts: 26,
  signatures: [
    { algorithm: 'ML-DSA-87 (FIPS 204)', value: '0xa84b3798b9371d4f7c81607b7c98bf3088b4f63c0c9a40fa7a7f43899638bd5653c01c71ae3ff2dcd61e1de99a9f4f05' },
    { algorithm: 'Falcon-1024', value: '0xe2d4e187e4455fdd72c123e108463c0076cfc4cd6d14567fd2a15b2a18d7104bff7a56c7c63953b5b70655d2a067bed3' },
    { algorithm: 'SLH-DSA (FIPS 205)', value: '0xb292081c635655c337d872540e1024dd9b204045a9dc70bd7f99c0292461cccc96652d6df32141cfcbe72657e9f60a93' }
  ],
  indices: [
    { key: 'S_sys', label: 'Systemic risk (S_sys)', value: '0.136', delta: '-0.001', band: 'GREEN', note: 'New epoch low.', evidenceId: 's_sys' },
    { key: 'G-SRI', label: 'Global systemic risk index', value: '21.9', delta: '-0.1', band: 'GREEN', note: 'New epoch low; 73rd improving window of the last 74.', evidenceId: 'g_sri' },
    { key: 'C-SRI', label: 'Compliance-side risk', value: '12.3', delta: '-0.1', band: 'GREEN', note: 'Containment-side composite.', evidenceId: 'c_sri' },
    { key: 'G-SRI-VII', label: 'Phase VII readiness band', value: '24.5', delta: '-0.1', band: 'GREEN', note: 'Verification-and-integrity sub-index. Volatility band stable.', evidenceId: 'g_sri_vii' },
    { key: 'A-SRI', label: 'Alignment-side risk', value: '15.5', delta: '-0.1', band: 'GREEN', note: 'Alignment sub-index.', evidenceId: 'a_sri' },
    { key: 'P-SRI', label: 'Propagation risk', value: '10.8', delta: '-0.1', band: 'GREEN', note: 'Privacy sub-index.', evidenceId: 'p_sri' },
    { key: 'CGR-I', label: 'Constitutional-grade readiness', value: '15.3', delta: '-0.1', band: 'GREEN', note: 'Compute governance risk index.', evidenceId: 'cgr_i' },
    { key: 'CCR-I', label: 'Cryptographic governance readiness', value: '13.9', delta: '-0.1', band: 'GREEN', note: 'Constitutional compliance risk index.', evidenceId: 'ccr_i' },
    { key: 'p(doom)', label: 'Ensemble p(doom)', value: '0.05%', delta: 'HELD', band: 'GREEN', note: 'Held at the 0.05% kernel floor (floor reached in dossier-337; no further decrement claimed).', evidenceId: 'p_doom' },
    { key: 'p(doom)_kernel', label: 'Kernel density p(doom)', value: '0.05%', delta: '0.00 pp', band: 'GREEN', note: 'Kernel floor steady.', evidenceId: 'p_doom_kernel' },
    { key: 'DRIFT', label: 'Delta_drift', value: '0.0 sigma', delta: '0.0 sigma', band: 'GREEN', note: '60th consecutive centered window.', evidenceId: 'drift' },
    { key: 'OSCAL', label: 'Delta_OSCAL', value: '+0 controls (rev 1165)', delta: 'nominal', band: 'GREEN', note: 'Catalog rev 1165 steady-state, no control-dictionary deltas.', evidenceId: 'oscal_drift' },
    { key: 'QUOTE', label: 'Evidence quote age', value: '12 h max', delta: 'within floor', band: 'GREEN', note: 'Freshest sealed exhibit quote 12 h old; inside the 19 h bound.' }
  ],
  domains: [
    { id: '01', name: 'Constitutional Attestation', status: 'GREEN', note: '75th consecutive GREEN window; TLA+ rev 1219 (89/89, +1 Monday college-resumption quorum invariant).' },
    { id: '02', name: 'Containment Envelope', status: 'GREEN', note: 'Included in the 75th all-GREEN domain window.' },
    { id: '03', name: 'Compute Governance', status: 'GREEN', note: 'BASELINE whole window; 33rd consecutive drill-free window with zero ELEVATED excursions.' },
    { id: '04', name: 'Evidence & Sealing', status: 'GREEN', note: '26/26 artefacts sealed. Chain-linked to dossier-361 root 0x2bf65ac3dd7c27ea7a144dc020c3e6e48fa866c8ada710d2ab584eb175745539.' },
    { id: '05', name: 'Identity & Keys', status: 'GREEN', note: 'vkFM key rotation steady.' },
    { id: '06', name: 'Model Provenance', status: 'GREEN', note: 'zkML records held (99.5%, p99 3.4 s); TEE 52/52 at 99.7% (43rd window at or above 99.6%); ZTAI-02 74th closed window at 100%.' },
    { id: '07', name: 'Data & Retrieval Integrity', status: 'GREEN', note: 'Bit-identical replay discipline in force (REPLAY-RB-2026-362).' },
    { id: '08', name: 'Cross-Border Custody', status: 'GREEN', note: 'Included in the 75th all-GREEN domain window.' },
    { id: '09', name: 'Market Conduct & Fairness', status: 'GREEN', note: 'DI 0.950 (fresh Monday sampling, 75th compliant window, at or above 0.800).' },
    { id: '10', name: 'Long-Horizon Stewardship', status: 'GREEN', note: 'Omega-GAR restated; Infinity Pillar 99% held.' }
  ],
  drills: [
    { name: 'MONDAY NORMAL (no DRILL this window)', outcome: 'BASELINE', note: 'College votes resumed 5/5. N-99 closed at 99.6%; N-100 opened at 09:15 UTC. No DRILL (Monday cadence). DRILL-055 week remains CLOSED. 33rd window under the confirmed 3 m 08 s / 3 m 07 s reference mark.' },
    { name: 'REPLAY-RB-2026-362', outcome: 'BIT-IDENTICAL', note: 'Panels 13-15 replay determinism 1,582 checks, 100% bit-identical (33rd window under the confirmed mark); ASA drift +0.01 sigma contained; kill-switch heartbeats 5/5 nominal (median 1.6 s).' }
  ],
  regimes: [
    'EU AI Act (incl. Digital Omnibus (EU) 2026/1744 deferral tracking)', 'NIST AI RMF 1.0 / AI 600-1 (GenAI profile)', 'ISO/IEC 42001 (AIMS)',
    'Basel III/IV', 'SR 11-7', 'SR 26-2', 'DORA', 'NIS2', 'GDPR', 'MAS/HKMA FEAT', 'FCA SMCR & Consumer Duty',
    'HKMA Fintech 2030 AI2', 'SEC Rule 17a-4', 'FCRA/ECOA', 'ICGC/GASO', 'Interstellar AI Governance Accord', 'Galactic Treaty Framework'
  ],
  continuityProtocols: 'CP-001..CP-010 all GREEN (74th consecutive window)',
  alertLevel: 'GREEN (EL-1); compute governance BASELINE throughout the window',
  omegaGar: { cesi: '0.587', ucsi: '0.757', uci: '0.783', cds: '0.077', infinityPillar: '99%' }
};
