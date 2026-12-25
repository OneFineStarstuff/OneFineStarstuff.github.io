import { SealedDossier } from '../types/gien';

// Sealed fixture: GIEN-DOSSIER-2026-359 (window 2026-12-24 09:00 UTC -> 2026-12-25 09:00 UTC).
// Source of truth: GIEN_Daily_Dossier_2026-12-25.md (WP-203, PR #416, merged 2026-12-25 09:05:17Z).
// Values match the sealed dossier. Simulated governance figures, not live telemetry.
// The sealed Friday text does not restate Omega-GAR or a continuity-protocol streak. Those fields say so.
// ML-DSA is labeled FIPS 204, per the standing WP-193 corrigendum. The dossier text itself says "primary".
export const DOSSIER_359: SealedDossier = {
  dossierId: 'GIEN-DOSSIER-2026-359',
  workPackage: 'WP-203 (PR #416, merged 2026-12-25 09:05:17Z)',
  window: '2026-12-24 09:00 UTC -> 2026-12-25 09:00 UTC (Friday normal edition: college votes 5/5; no DRILL scheduled; DRILL-055 week remains CLOSED; reference mark confirmed at 3 m 08 s / 3 m 07 s; 31st window under the confirmed mark; zk-STARK Stage C build day 58; compute governance BASELINE whole window)',
  merkleRoot: '0xf2229b7b2dcb9ab62c2673e997a0f28097d045d7babd6c94d616a6d21f4ec72f',
  artefacts: 26,
  signatures: [
    { algorithm: 'ML-DSA-87 (FIPS 204)', value: '0x6eef304a17f2962a65ac4a1b2e46eb90fb7992b8155b9560cad387fb332b3e6e' },
    { algorithm: 'Falcon-1024', value: '0xb95d8b27275b85add4cb090af115f694ccf23ad7285c82c7ae0dae8273c7eb4d' },
    { algorithm: 'SLH-DSA (FIPS 205)', value: '0x2aa93357ca3586a45ec41d84c4ddaf22eb6de552895a8dd179eedf4cfeaeacc5' }
  ],
  indices: [
    { key: 'S_sys', label: 'Systemic risk (S_sys)', value: '0.138', delta: '-0.001', band: 'GREEN', note: 'New epoch low.', evidenceId: 's_sys' },
    { key: 'G-SRI', label: 'Global systemic risk index', value: '22.1', delta: '-0.1', band: 'GREEN', note: 'New epoch low; 71st improving window of the last 72.', evidenceId: 'g_sri' },
    { key: 'C-SRI', label: 'Compliance-side risk', value: '12.5', delta: '-0.1', band: 'GREEN', note: 'Containment-side composite.', evidenceId: 'c_sri' },
    { key: 'G-SRI-VII', label: 'Phase VII readiness band', value: '24.7', delta: '-0.1', band: 'GREEN', note: 'Verification-and-integrity sub-index. Volatility band stable.', evidenceId: 'g_sri_vii' },
    { key: 'A-SRI', label: 'Alignment-side risk', value: '15.7', delta: '-0.1', band: 'GREEN', note: 'Alignment sub-index.', evidenceId: 'a_sri' },
    { key: 'P-SRI', label: 'Propagation risk', value: '11.0', delta: '-0.1', band: 'GREEN', note: 'Privacy sub-index.', evidenceId: 'p_sri' },
    { key: 'CGR-I', label: 'Constitutional-grade readiness', value: '15.5', delta: '-0.1', band: 'GREEN', note: 'Compute governance risk index.', evidenceId: 'cgr_i' },
    { key: 'CCR-I', label: 'Cryptographic governance readiness', value: '14.1', delta: '-0.1', band: 'GREEN', note: 'Constitutional compliance risk index.', evidenceId: 'ccr_i' },
    { key: 'p(doom)', label: 'Ensemble p(doom)', value: '0.05%', delta: 'HELD', band: 'GREEN', note: 'Held at the 0.05% kernel floor (floor reached in dossier-337; no further decrement claimed).', evidenceId: 'p_doom' },
    { key: 'p(doom)_kernel', label: 'Kernel density p(doom)', value: '0.05%', delta: '0.00 pp', band: 'GREEN', note: 'Kernel floor steady.', evidenceId: 'p_doom_kernel' },
    { key: 'DRIFT', label: 'Delta_drift', value: '0.0 sigma', delta: '0.0 sigma', band: 'GREEN', note: '58th consecutive centered window.', evidenceId: 'drift' },
    { key: 'OSCAL', label: 'Delta_OSCAL', value: '+0 controls (rev 1165)', delta: 'nominal', band: 'GREEN', note: 'Catalog rev 1165 steady-state, no control-dictionary deltas.', evidenceId: 'oscal_drift' },
    { key: 'QUOTE', label: 'Evidence quote age', value: '12 h max', delta: 'within floor', band: 'GREEN', note: 'Freshest sealed exhibit quote 12 h old; inside the 19 h bound.' }
  ],
  domains: [
    { id: '01', name: 'Constitutional Attestation', status: 'GREEN', note: '73rd consecutive GREEN window; TLA+ rev 1218 (88/88).' },
    { id: '02', name: 'Containment Envelope', status: 'GREEN', note: 'Included in the 73rd all-GREEN domain window. No separate note in the sealed dossier.' },
    { id: '03', name: 'Compute Governance', status: 'GREEN', note: 'BASELINE whole window; 31st consecutive drill-free window with zero ELEVATED excursions.' },
    { id: '04', name: 'Evidence & Sealing', status: 'GREEN', note: '26/26 artefacts sealed. Chain-linked to dossier-358 root 0x553525a3990f2fc47c8683a8f4c9133bea92d5af86a536bee655be22a0abeec1.' },
    { id: '05', name: 'Identity & Keys', status: 'GREEN', note: 'vkFM key rotation steady.' },
    { id: '06', name: 'Model Provenance', status: 'GREEN', note: 'zkML records held (99.5%, p99 3.4 s); TEE 52/52 at 99.7% (41st window at or above 99.6%); ZTAI-02 72nd closed window at 100%.' },
    { id: '07', name: 'Data & Retrieval Integrity', status: 'GREEN', note: 'Bit-identical replay discipline in force (REPLAY-RB-2026-359).' },
    { id: '08', name: 'Cross-Border Custody', status: 'GREEN', note: 'Included in the 73rd all-GREEN domain window. No separate note in the sealed dossier.' },
    { id: '09', name: 'Market Conduct & Fairness', status: 'GREEN', note: 'DI 0.949 compliant (74th compliant window, fresh Friday sampling, at or above 0.800).' },
    { id: '10', name: 'Long-Horizon Stewardship', status: 'GREEN', note: 'Included in the 73rd all-GREEN domain window. Omega-GAR figures were not restated in the sealed Friday dossier.' }
  ],
  drills: [
    { name: 'CONFIRMED-MARK STEADY STATE (no DRILL this window)', outcome: 'BASELINE', note: 'No DRILL executed (Friday cadence); DRILL-055 week remains CLOSED; 31st window under the confirmed 3 m 08 s / 3 m 07 s reference mark. College votes 5/5 (N-99 closed at 99.6% participation; N-100 opened).' },
    { name: 'REPLAY-RB-2026-359', outcome: 'BIT-IDENTICAL', note: 'Panels 13-15 replay determinism 1,576 checks, 100% bit-identical (31st window under the confirmed mark); ASA drift +0.01 sigma contained; kill-switch heartbeats 5/5 nominal (median 1.6 s).' }
  ],
  regimes: [
    'EU AI Act (incl. Digital Omnibus (EU) 2026/1744 deferral tracking)', 'NIST AI RMF 1.0 / AI 600-1 (GenAI profile)', 'ISO/IEC 42001 (AIMS)',
    'Basel III/IV', 'SR 11-7', 'SR 26-2', 'DORA', 'NIS2', 'GDPR', 'MAS/HKMA FEAT', 'FCA SMCR & Consumer Duty',
    'HKMA Fintech 2030 AI2', 'SEC Rule 17a-4', 'FCRA/ECOA', 'ICGC/GASO', 'Interstellar AI Governance Accord', 'Galactic Treaty Framework'
  ],
  continuityProtocols: 'CP-001..CP-010 were not restated in the sealed Friday dossier; no streak is claimed',
  alertLevel: 'GREEN (EL-1); compute governance BASELINE throughout the window',
  omegaGar: {
    cesi: 'not restated',
    ucsi: 'not restated',
    uci: 'not restated',
    cds: 'not restated',
    infinityPillar: 'not restated'
  }
};
