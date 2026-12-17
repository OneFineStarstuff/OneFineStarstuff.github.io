import { SealedDossier } from '../types/gien';

// Sealed fixture: GIEN-DOSSIER-2026-351 (window 2026-12-16 09:00 UTC -> 2026-12-17 09:00 UTC).
// Source of truth: GIEN_Daily_Dossier_2026-12-17.md (WP-187, merge 1a28a7c5, merged 2026-12-17 09:45:06Z).
// Values match the sealed dossier. Simulated governance figures, not live telemetry.
export const DOSSIER_351: SealedDossier = {
  dossierId: 'GIEN-DOSSIER-2026-351',
  workPackage: 'WP-187 (merge 1a28a7c5, merged 2026-12-17 09:45:06Z)',
  window: '2026-12-16 09:00 UTC -> 2026-12-17 09:00 UTC (Thursday normal edition: college votes 5/5; no DRILL (Thursday cadence); DRILL-055 week remains CLOSED; reference mark confirmed at 3 m 08 s / 3 m 07 s; 23rd window under the confirmed mark; zk-STARK Stage C build day 50; compute governance BASELINE whole window)',
  merkleRoot: '0x92925288e093a761421d67715cdb2bb5217ba5ea1bb5dbd8e06cced490aaef07',
  artefacts: 26,
  signatures: [
    { algorithm: 'ML-DSA-87 (FIPS 204)', value: '0x97754ae2068eb66ba8f95cc8e68335e8016fed849278252cdad53cd938c66a6a' },
    { algorithm: 'Falcon-1024', value: '0x1bebc463cc71f4bb53759ef938a95b80ec4330a49c45195b6ae93b07bc9725b3' },
    { algorithm: 'SLH-DSA (FIPS 205)', value: '0x091fe3b8b9eed3fd24e32ee3fb7cb5122764be952a033cf6f6cedbfd76273328' }
  ],
  indices: [
    { key: 'S_sys', label: 'Systemic risk (S_sys)', value: '0.146', delta: '-0.001', band: 'GREEN', note: 'New epoch low.', evidenceId: 's_sys' },
    { key: 'G-SRI', label: 'Global systemic risk index', value: '22.9', delta: '-0.1', band: 'GREEN', note: 'New epoch low; 63rd improving window of the last 64.', evidenceId: 'g_sri' },
    { key: 'C-SRI', label: 'Compliance-side risk', value: '13.3', delta: '-0.1', band: 'GREEN', note: 'Containment-side composite.', evidenceId: 'c_sri' },
    { key: 'G-SRI-VII', label: 'Phase VII readiness band', value: '25.5', delta: '-0.1', band: 'GREEN', note: 'Verification-and-integrity sub-index. Volatility band stable.', evidenceId: 'g_sri_vii' },
    { key: 'A-SRI', label: 'Alignment-side risk', value: '16.5', delta: '-0.1', band: 'GREEN', note: 'Alignment sub-index.', evidenceId: 'a_sri' },
    { key: 'P-SRI', label: 'Propagation risk', value: '11.8', delta: '-0.1', band: 'GREEN', note: 'Privacy sub-index.', evidenceId: 'p_sri' },
    { key: 'CGR-I', label: 'Constitutional-grade readiness', value: '16.3', delta: '-0.1', band: 'GREEN', note: 'Compute governance risk index.', evidenceId: 'cgr_i' },
    { key: 'CCR-I', label: 'Cryptographic governance readiness', value: '14.9', delta: '-0.1', band: 'GREEN', note: 'Constitutional compliance risk index.', evidenceId: 'ccr_i' },
    { key: 'p(doom)', label: 'Ensemble p(doom)', value: '0.05%', delta: 'HELD', band: 'GREEN', note: 'Held at the 0.05% kernel floor (floor reached in dossier-337; no further decrement claimed).', evidenceId: 'p_doom' },
    { key: 'p(doom)_kernel', label: 'Kernel density p(doom)', value: '0.05%', delta: '0.00 pp', band: 'GREEN', note: 'Kernel floor steady.', evidenceId: 'p_doom_kernel' },
    { key: 'DRIFT', label: 'Delta_drift', value: '0.0 sigma', delta: '0.0 sigma', band: 'GREEN', note: '50th consecutive centered window.', evidenceId: 'drift' },
    { key: 'OSCAL', label: 'Delta_OSCAL', value: '+0 controls (rev 1165)', delta: 'nominal', band: 'GREEN', note: 'Catalog rev 1165 steady-state, no control-dictionary deltas.', evidenceId: 'oscal_drift' },
    { key: 'QUOTE', label: 'Evidence quote age', value: '12 h max', delta: 'within floor', band: 'GREEN', note: 'Freshest sealed exhibit quote 12 h old; inside the 19 h bound.' }
  ],
  domains: [
    { id: '01', name: 'Constitutional Attestation', status: 'GREEN', note: '65th consecutive GREEN window; TLA+ rev 1211 (81/81).' },
    { id: '02', name: 'Containment Envelope', status: 'GREEN', note: 'Steady.' },
    { id: '03', name: 'Compute Governance', status: 'GREEN', note: 'BASELINE whole window; 23rd consecutive drill-free window with zero ELEVATED excursions.' },
    { id: '04', name: 'Evidence & Sealing', status: 'GREEN', note: '26/26 artefacts sealed. Chain-linked to dossier-350 root 0xa18bee345100f3484f8111d49aca1d232179fe9b2f69aaf05004151598b8f6a4.' },
    { id: '05', name: 'Identity & Keys', status: 'GREEN', note: 'vkFMv4 draft remains inert on main (WP-136).' },
    { id: '06', name: 'Model Provenance', status: 'GREEN', note: 'zkML records held (99.5%, p99 3.4 s); TEE 52/52 at 99.7% (33rd window at or above 99.6%); ZTAI-02 64th closed window at 100%.' },
    { id: '07', name: 'Data & Retrieval Integrity', status: 'GREEN', note: 'Bit-identical replay discipline in force (REPLAY-RB-2026-351).' },
    { id: '08', name: 'Cross-Border Custody', status: 'GREEN', note: 'Steady.' },
    { id: '09', name: 'Market Conduct & Fairness', status: 'GREEN', note: 'DI 0.942 compliant (67th compliant window, fresh Thursday sampling, at or above 0.800).' },
    { id: '10', name: 'Long-Horizon Stewardship', status: 'GREEN', note: 'Omega-GAR steady; Infinity Pillar 99% held.' }
  ],
  drills: [
    { name: 'CONFIRMED-MARK STEADY STATE (no DRILL this window)', outcome: 'BASELINE', note: 'No DRILL executed (Thursday cadence); DRILL-055 week remains CLOSED; 23rd window under the confirmed 3 m 08 s / 3 m 07 s reference mark. College votes 5/5 (N-93 closed at 99.6% participation; N-94 opened).' },
    { name: 'REPLAY-RB-2026-351', outcome: 'BIT-IDENTICAL', note: 'Panels 13-15 replay determinism 1,552 checks, 100% bit-identical (23rd window under the confirmed mark); ASA drift +0.01 sigma contained; kill-switch heartbeats 5/5 nominal (median 1.6 s).' }
  ],
  regimes: [
    'EU AI Act (incl. Digital Omnibus (EU) 2026/1744 deferral tracking)', 'NIST AI RMF 1.0 / AI 600-1 (GenAI profile)', 'ISO/IEC 42001 (AIMS)',
    'Basel III/IV', 'SR 11-7', 'SR 26-2', 'DORA', 'NIS2', 'GDPR', 'MAS/HKMA FEAT', 'FCA SMCR & Consumer Duty',
    'HKMA Fintech 2030 AI2', 'SEC Rule 17a-4', 'FCRA/ECOA', 'ICGC/GASO', 'Interstellar AI Governance Accord', 'Galactic Treaty Framework'
  ],
  continuityProtocols: 'CP-001..CP-010 all GREEN (64th consecutive window)',
  alertLevel: 'GREEN (EL-1); compute governance BASELINE throughout the window',
  omegaGar: { cesi: '0.577', ucsi: '0.747', uci: '0.773', cds: '0.087', infinityPillar: '99%' }
};
