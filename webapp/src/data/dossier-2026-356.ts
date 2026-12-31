import { SealedDossier } from '../types/gien';

// Sealed fixture: GIEN-DOSSIER-2026-356 (window 2026-12-21 09:00 UTC -> 2026-12-22 09:00 UTC).
// Source of truth: GIEN_Daily_Dossier_2026-12-22.md (WP-199, PR #402, merged 2026-12-22 09:51:25Z).
// Values match the sealed dossier. Simulated governance figures, not live telemetry.
// ML-DSA is labeled FIPS 204, per the standing WP-193 corrigendum. The dossier text itself says "primary".
export const DOSSIER_356: SealedDossier = {
  dossierId: 'GIEN-DOSSIER-2026-356',
  workPackage: 'WP-199 (PR #402, merged 2026-12-22 09:51:25Z)',
  window: '2026-12-21 09:00 UTC -> 2026-12-22 09:00 UTC (Tuesday normal edition: college votes 5/5; no DRILL scheduled; DRILL-055 week remains CLOSED; reference mark confirmed at 3 m 08 s / 3 m 07 s; 28th window under the confirmed mark; zk-STARK Stage C build day 55; compute governance BASELINE whole window)',
  merkleRoot: '0x991cab96e446990c63236ab1003690ad656bd973d2d885affb8873501fd08bef',
  artefacts: 26,
  signatures: [
    { algorithm: 'ML-DSA-87 (FIPS 204)', value: '0xe47175409352fd56ab51cd304520baa85d785f3d32cb7a062840336c91723f46' },
    { algorithm: 'Falcon-1024', value: '0x21aaa7f985d316a0f6304a390bb78d95259185a7b08b625fbc2b12b8b380fd9c' },
    { algorithm: 'SLH-DSA (FIPS 205)', value: '0xf17dbed9951730b45543dcb3bd275b0440b1047765b1d082e5b10bae7b961c6b' }
  ],
  indices: [
    { key: 'S_sys', label: 'Systemic risk (S_sys)', value: '0.141', delta: '-0.001', band: 'GREEN', note: 'New epoch low.', evidenceId: 's_sys' },
    { key: 'G-SRI', label: 'Global systemic risk index', value: '22.4', delta: '-0.1', band: 'GREEN', note: 'New epoch low; 68th improving window of the last 69.', evidenceId: 'g_sri' },
    { key: 'C-SRI', label: 'Compliance-side risk', value: '12.8', delta: '-0.1', band: 'GREEN', note: 'Containment-side composite.', evidenceId: 'c_sri' },
    { key: 'G-SRI-VII', label: 'Phase VII readiness band', value: '25.0', delta: '-0.1', band: 'GREEN', note: 'Verification-and-integrity sub-index. Volatility band stable.', evidenceId: 'g_sri_vii' },
    { key: 'A-SRI', label: 'Alignment-side risk', value: '16.0', delta: '-0.1', band: 'GREEN', note: 'Alignment sub-index.', evidenceId: 'a_sri' },
    { key: 'P-SRI', label: 'Propagation risk', value: '11.3', delta: '-0.1', band: 'GREEN', note: 'Privacy sub-index.', evidenceId: 'p_sri' },
    { key: 'CGR-I', label: 'Constitutional-grade readiness', value: '15.8', delta: '-0.1', band: 'GREEN', note: 'Compute governance risk index.', evidenceId: 'cgr_i' },
    { key: 'CCR-I', label: 'Cryptographic governance readiness', value: '14.4', delta: '-0.1', band: 'GREEN', note: 'Constitutional compliance risk index.', evidenceId: 'ccr_i' },
    { key: 'p(doom)', label: 'Ensemble p(doom)', value: '0.05%', delta: 'HELD', band: 'GREEN', note: 'Held at the 0.05% kernel floor (floor reached in dossier-337; no further decrement claimed).', evidenceId: 'p_doom' },
    { key: 'p(doom)_kernel', label: 'Kernel density p(doom)', value: '0.05%', delta: '0.00 pp', band: 'GREEN', note: 'Kernel floor steady.', evidenceId: 'p_doom_kernel' },
    { key: 'DRIFT', label: 'Delta_drift', value: '0.0 sigma', delta: '0.0 sigma', band: 'GREEN', note: '55th consecutive centered window.', evidenceId: 'drift' },
    { key: 'OSCAL', label: 'Delta_OSCAL', value: '+0 controls (rev 1165)', delta: 'nominal', band: 'GREEN', note: 'Catalog rev 1165 steady-state, no control-dictionary deltas.', evidenceId: 'oscal_drift' },
    { key: 'QUOTE', label: 'Evidence quote age', value: '12 h max', delta: 'within floor', band: 'GREEN', note: 'Freshest sealed exhibit quote 12 h old; inside the 19 h bound.' }
  ],
  domains: [
    { id: '01', name: 'Constitutional Attestation', status: 'GREEN', note: '70th consecutive GREEN window; TLA+ rev 1215 (85/85).' },
    { id: '02', name: 'Containment Envelope', status: 'GREEN', note: 'Steady.' },
    { id: '03', name: 'Compute Governance', status: 'GREEN', note: 'BASELINE whole window; 28th consecutive drill-free window with zero ELEVATED excursions.' },
    { id: '04', name: 'Evidence & Sealing', status: 'GREEN', note: '26/26 artefacts sealed. Chain-linked to dossier-355 root 0x8bc9f7ee8ef1d6cab13c63ffe9164cd6e0901de5a98c49c80b728f3d48662f56.' },
    { id: '05', name: 'Identity & Keys', status: 'GREEN', note: 'vkFM key rotation stable.' },
    { id: '06', name: 'Model Provenance', status: 'GREEN', note: 'zkML records held (99.5%, p99 3.4 s); TEE 52/52 at 99.7% (38th window at or above 99.6%); ZTAI-02 69th closed window at 100%.' },
    { id: '07', name: 'Data & Retrieval Integrity', status: 'GREEN', note: 'Bit-identical replay discipline in force (REPLAY-RB-2026-356).' },
    { id: '08', name: 'Cross-Border Custody', status: 'GREEN', note: 'Steady.' },
    { id: '09', name: 'Market Conduct & Fairness', status: 'GREEN', note: 'DI 0.946 compliant (71st compliant window, fresh Tuesday sampling, at or above 0.800).' },
    { id: '10', name: 'Long-Horizon Stewardship', status: 'GREEN', note: 'Omega-GAR steady; Infinity Pillar 99% held.' }
  ],
  drills: [
    { name: 'CONFIRMED-MARK STEADY STATE (no DRILL this window)', outcome: 'BASELINE', note: 'No DRILL executed (Tuesday cadence); DRILL-055 week remains CLOSED; 28th window under the confirmed 3 m 08 s / 3 m 07 s reference mark. College votes 5/5 (N-96 closed at 99.6% participation; N-97 opened).' },
    { name: 'REPLAY-RB-2026-356', outcome: 'BIT-IDENTICAL', note: 'Panels 13-15 replay determinism 1,567 checks, 100% bit-identical (28th window under the confirmed mark); ASA drift +0.01 sigma contained; kill-switch heartbeats 5/5 nominal (median 1.6 s).' }
  ],
  regimes: [
    'EU AI Act (incl. Digital Omnibus (EU) 2026/1744 deferral tracking)', 'NIST AI RMF 1.0 / AI 600-1 (GenAI profile)', 'ISO/IEC 42001 (AIMS)',
    'Basel III/IV', 'SR 11-7', 'SR 26-2', 'DORA', 'NIS2', 'GDPR', 'MAS/HKMA FEAT', 'FCA SMCR & Consumer Duty',
    'HKMA Fintech 2030 AI2', 'SEC Rule 17a-4', 'FCRA/ECOA', 'ICGC/GASO', 'Interstellar AI Governance Accord', 'Galactic Treaty Framework'
  ],
  continuityProtocols: 'CP-001..CP-010 all GREEN (69th consecutive window)',
  alertLevel: 'GREEN (EL-1); compute governance BASELINE throughout the window',
  omegaGar: { cesi: '0.582', ucsi: '0.752', uci: '0.778', cds: '0.082', infinityPillar: '99%' }
};
