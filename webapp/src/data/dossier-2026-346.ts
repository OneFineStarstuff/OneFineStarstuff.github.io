import { SealedDossier } from '../types/gien';

// Sealed fixture: GIEN-DOSSIER-2026-346 (window 2026-12-11 09:00 UTC -> 2026-12-12 09:00 UTC).
// Source of truth: GIEN_Daily_Dossier_2026-12-12.md (WP-169, PR #360, merged 2026-12-12 09:53:45Z).
// Values match the sealed dossier. Simulated governance figures, not live telemetry.
export const DOSSIER_346: SealedDossier = {
  dossierId: 'GIEN-DOSSIER-2026-346',
  workPackage: 'WP-169 (PR #360, merged 2026-12-12 09:53:45Z)',
  window: '2026-12-11 09:00 UTC -> 2026-12-12 09:00 UTC (Saturday weekly-aggregation edition: college votes 5/5; no DRILL scheduled; DRILL-055 week remains CLOSED; reference mark confirmed at 3 m 08 s / 3 m 07 s; 19th full window under the confirmed mark; zk-STARK Stage C build day 45; compute governance BASELINE whole window)',
  merkleRoot: '0xdb4afde61955ed18327b1838f15e908a7a3b6afefb3c7b1339712e046e9d2732',
  artefacts: 26,
  signatures: [
    { algorithm: 'ML-DSA-87 (FIPS 204)', value: '0xb54de9d41da8c0365ce0dba2c8dfe6b3fe16d2a09b8bb847fe7773514cb823c6' },
    { algorithm: 'Falcon-1024', value: '0x160ee04f4eed836abd06d11ae7350e38dc992556ce7656ca99ad36ae261e2a6d' },
    { algorithm: 'SLH-DSA (FIPS 205)', value: '0x810df37a9daaa24101e8d23762d0f79d9686847feac83f29ef1af7590c99d39d' }
  ],
  indices: [
    { key: 'S_sys', label: 'Systemic risk (S_sys)', value: '0.151', delta: '-0.001', band: 'GREEN', note: 'New epoch low.', evidenceId: 's_sys' },
    { key: 'G-SRI', label: 'Global systemic risk index', value: '23.4', delta: '-0.1', band: 'GREEN', note: 'New epoch low; 58th improving window of the last 59.', evidenceId: 'g_sri' },
    { key: 'C-SRI', label: 'Compliance-side risk', value: '13.8', delta: '-0.1', band: 'GREEN', note: 'Containment-side composite.', evidenceId: 'c_sri' },
    { key: 'G-SRI-VII', label: 'Phase VII readiness band', value: '26.0', delta: '-0.1', band: 'GREEN', note: 'Verification-and-integrity sub-index. Volatility band stable.', evidenceId: 'g_sri_vii' },
    { key: 'A-SRI', label: 'Alignment-side risk', value: '17.0', delta: '-0.1', band: 'GREEN', note: 'Alignment sub-index.', evidenceId: 'a_sri' },
    { key: 'P-SRI', label: 'Propagation risk', value: '12.3', delta: '-0.1', band: 'GREEN', note: 'Privacy sub-index.', evidenceId: 'p_sri' },
    { key: 'CGR-I', label: 'Constitutional-grade readiness', value: '16.8', delta: '-0.1', band: 'GREEN', note: 'Compute governance risk index.', evidenceId: 'cgr_i' },
    { key: 'CCR-I', label: 'Cryptographic governance readiness', value: '15.4', delta: '-0.1', band: 'GREEN', note: 'Constitutional compliance risk index.', evidenceId: 'ccr_i' },
    { key: 'p(doom)', label: 'Ensemble p(doom)', value: '0.05%', delta: 'HELD', band: 'GREEN', note: 'Held at the 0.05% kernel floor (floor reached in dossier-337; no further decrement claimed).', evidenceId: 'p_doom' },
    { key: 'p(doom)_kernel', label: 'Kernel density p(doom)', value: '0.05%', delta: '0.00 pp', band: 'GREEN', note: 'Kernel floor steady.', evidenceId: 'p_doom_kernel' },
    { key: 'DRIFT', label: 'Delta_drift', value: '0.0 sigma', delta: '0.0 sigma', band: 'GREEN', note: '45th consecutive centered window.', evidenceId: 'drift' },
    { key: 'OSCAL', label: 'Delta_OSCAL', value: '+0 controls (rev 1165)', delta: 'nominal', band: 'GREEN', note: 'Catalog rev 1165 steady-state, no control-dictionary deltas.', evidenceId: 'oscal_drift' },
    { key: 'QUOTE', label: 'Evidence quote age', value: '12 h max', delta: 'within floor', band: 'GREEN', note: 'Freshest sealed exhibit quote 12 h old; inside the 19 h bound.' }
  ],
  domains: [
    { id: '01', name: 'Constitutional Attestation', status: 'GREEN', note: '60th consecutive GREEN window; TLA+ rev 1207 (77/77).' },
    { id: '02', name: 'Containment Envelope', status: 'GREEN', note: 'Steady.' },
    { id: '03', name: 'Compute Governance', status: 'GREEN', note: 'BASELINE whole window; 18th consecutive drill-free window with zero ELEVATED excursions.' },
    { id: '04', name: 'Evidence & Sealing', status: 'GREEN', note: '26/26 artefacts sealed. Chain-linked to dossier-345 root 0x4f88b338cc095593ab3ac83b37a4e53868c86c47fb7e66c02db89c46e316f906.' },
    { id: '05', name: 'Identity & Keys', status: 'GREEN', note: 'vkFMv4 draft remains inert on main (WP-136).' },
    { id: '06', name: 'Model Provenance', status: 'GREEN', note: 'zkML records held (99.5%, p99 3.4 s); TEE 52/52 at 99.7% (28th window at or above 99.6%); ZTAI-02 59th closed window at 100%.' },
    { id: '07', name: 'Data & Retrieval Integrity', status: 'GREEN', note: 'Bit-identical replay discipline in force (REPLAY-RB-2026-346).' },
    { id: '08', name: 'Cross-Border Custody', status: 'GREEN', note: 'Steady.' },
    { id: '09', name: 'Market Conduct & Fairness', status: 'GREEN', note: 'DI 0.938 compliant (64th consecutive window at or above 0.800).' },
    { id: '10', name: 'Long-Horizon Stewardship', status: 'GREEN', note: 'Omega-GAR steady; Infinity Pillar 99% held.' }
  ],
  drills: [
    { name: 'CONFIRMED-MARK STEADY STATE (no DRILL this window)', outcome: 'BASELINE', note: 'No DRILL executed (Saturday weekly-aggregation cadence); DRILL-055 week remains CLOSED; 19th full window under the confirmed 3 m 08 s / 3 m 07 s reference mark.' },
    { name: 'REPLAY-RB-2026-346', outcome: 'BIT-IDENTICAL', note: 'Panels 13-15 replay determinism 1,537 checks, 100% bit-identical (18th window under the confirmed mark); ASA drift +0.01 sigma contained; kill-switch heartbeats 5/5 nominal (median 1.6 s).' }
  ],
  regimes: [
    'EU AI Act (incl. Digital Omnibus (EU) 2026/1744 deferral tracking)', 'NIST AI RMF 1.0 / AI 600-1 (GenAI profile)', 'ISO/IEC 42001 (AIMS)',
    'Basel III/IV', 'SR 11-7', 'SR 26-2', 'DORA', 'NIS2', 'GDPR', 'MAS/HKMA FEAT', 'FCA SMCR & Consumer Duty',
    'HKMA Fintech 2030 AI2', 'SEC Rule 17a-4', 'FCRA/ECOA', 'ICGC/GASO', 'Interstellar AI Governance Accord', 'Galactic Treaty Framework'
  ],
  continuityProtocols: 'CP-001..CP-010 all GREEN (59th consecutive window)',
  alertLevel: 'GREEN (EL-1); compute governance BASELINE throughout the window',
  omegaGar: { cesi: '0.572', ucsi: '0.742', uci: '0.768', cds: '0.092', infinityPillar: '99%' }
};
