import { SealedDossier } from '../types/gien';

// Sealed fixture: GIEN-DOSSIER-2026-348 (window 2026-12-13 09:00 UTC -> 2026-12-14 09:00 UTC).
// Source of truth: GIEN_Daily_Dossier_2026-12-14.md (WP-178, PR #371, merged 2026-12-14 11:04:37Z).
// Values match the sealed dossier. Simulated governance figures, not live telemetry.
export const DOSSIER_348: SealedDossier = {
  dossierId: 'GIEN-DOSSIER-2026-348',
  workPackage: 'WP-178 (PR #371, merged 2026-12-14 11:04:37Z)',
  window: '2026-12-13 09:00 UTC -> 2026-12-14 09:00 UTC (Monday normal edition: college votes resumed 5/5; no DRILL scheduled; DRILL-055 week remains CLOSED; reference mark confirmed at 3 m 08 s / 3 m 07 s; 21st window under the confirmed mark; zk-STARK Stage C build day 47; compute governance BASELINE whole window)',
  merkleRoot: '0x08bf1cc28a840eedeb6e3fec5bde5ae3ef1aa964b91407ec9ee33d083429f970',
  artefacts: 26,
  signatures: [
    { algorithm: 'ML-DSA-87 (FIPS 204)', value: '0x71b9750bdd01724ad9ad8bb44ae67e45c79a2f6807017a9d1690807782e26cf0' },
    { algorithm: 'Falcon-1024', value: '0x04115c9f44da7a399d3475c122858be09e2f857f6d09da54699b8dfc20ae4216' },
    { algorithm: 'SLH-DSA (FIPS 205)', value: '0x38a7177bdb781361cee05a10ecc1efa6d6e46f64df50a927d54e4e7bc9ed3abd' }
  ],
  indices: [
    { key: 'S_sys', label: 'Systemic risk (S_sys)', value: '0.149', delta: '-0.001', band: 'GREEN', note: 'New epoch low.', evidenceId: 's_sys' },
    { key: 'G-SRI', label: 'Global systemic risk index', value: '23.2', delta: '-0.1', band: 'GREEN', note: 'New epoch low; 60th improving window of the last 61.', evidenceId: 'g_sri' },
    { key: 'C-SRI', label: 'Compliance-side risk', value: '13.6', delta: '-0.1', band: 'GREEN', note: 'Containment-side composite.', evidenceId: 'c_sri' },
    { key: 'G-SRI-VII', label: 'Phase VII readiness band', value: '25.8', delta: '-0.1', band: 'GREEN', note: 'Verification-and-integrity sub-index. Volatility band stable.', evidenceId: 'g_sri_vii' },
    { key: 'A-SRI', label: 'Alignment-side risk', value: '16.8', delta: '-0.1', band: 'GREEN', note: 'Alignment sub-index.', evidenceId: 'a_sri' },
    { key: 'P-SRI', label: 'Propagation risk', value: '12.1', delta: '-0.1', band: 'GREEN', note: 'Privacy sub-index.', evidenceId: 'p_sri' },
    { key: 'CGR-I', label: 'Constitutional-grade readiness', value: '16.6', delta: '-0.1', band: 'GREEN', note: 'Compute governance risk index.', evidenceId: 'cgr_i' },
    { key: 'CCR-I', label: 'Cryptographic governance readiness', value: '15.2', delta: '-0.1', band: 'GREEN', note: 'Constitutional compliance risk index.', evidenceId: 'ccr_i' },
    { key: 'p(doom)', label: 'Ensemble p(doom)', value: '0.05%', delta: 'HELD', band: 'GREEN', note: 'Held at the 0.05% kernel floor (floor reached in dossier-337; no further decrement claimed).', evidenceId: 'p_doom' },
    { key: 'p(doom)_kernel', label: 'Kernel density p(doom)', value: '0.05%', delta: '0.00 pp', band: 'GREEN', note: 'Kernel floor steady.', evidenceId: 'p_doom_kernel' },
    { key: 'DRIFT', label: 'Delta_drift', value: '0.0 sigma', delta: '0.0 sigma', band: 'GREEN', note: '47th consecutive centered window.', evidenceId: 'drift' },
    { key: 'OSCAL', label: 'Delta_OSCAL', value: '+0 controls (rev 1165)', delta: 'nominal', band: 'GREEN', note: 'Catalog rev 1165 steady-state, no control-dictionary deltas.', evidenceId: 'oscal_drift' },
    { key: 'QUOTE', label: 'Evidence quote age', value: '12 h max', delta: 'within floor', band: 'GREEN', note: 'Freshest sealed exhibit quote 12 h old; inside the 19 h bound.' }
  ],
  domains: [
    { id: '01', name: 'Constitutional Attestation', status: 'GREEN', note: '62nd consecutive GREEN window; TLA+ rev 1208 (78/78).' },
    { id: '02', name: 'Containment Envelope', status: 'GREEN', note: 'Steady.' },
    { id: '03', name: 'Compute Governance', status: 'GREEN', note: 'BASELINE whole window; 20th consecutive drill-free window with zero ELEVATED excursions.' },
    { id: '04', name: 'Evidence & Sealing', status: 'GREEN', note: '26/26 artefacts sealed. Chain-linked to dossier-347 root 0xe60d72b437fe48be9cfb50cde999f741d7069beaed9c7c4e9d29c7f7ddacf920.' },
    { id: '05', name: 'Identity & Keys', status: 'GREEN', note: 'vkFMv4 draft remains inert on main (WP-136).' },
    { id: '06', name: 'Model Provenance', status: 'GREEN', note: 'zkML records held (99.5%, p99 3.4 s); TEE 52/52 at 99.7% (30th window at or above 99.6%); ZTAI-02 61st closed window at 100%.' },
    { id: '07', name: 'Data & Retrieval Integrity', status: 'GREEN', note: 'Bit-identical replay discipline in force (REPLAY-RB-2026-348).' },
    { id: '08', name: 'Cross-Border Custody', status: 'GREEN', note: 'Steady.' },
    { id: '09', name: 'Market Conduct & Fairness', status: 'GREEN', note: 'DI 0.939 compliant (64th compliant window, fresh Monday sampling, at or above 0.800).' },
    { id: '10', name: 'Long-Horizon Stewardship', status: 'GREEN', note: 'Omega-GAR steady; Infinity Pillar 99% held.' }
  ],
  drills: [
    { name: 'CONFIRMED-MARK STEADY STATE (no DRILL this window)', outcome: 'BASELINE', note: 'No DRILL executed (Monday cadence); DRILL-055 week remains CLOSED; 21st window under the confirmed 3 m 08 s / 3 m 07 s reference mark. College votes resumed 5/5 (N-90 closed at 99.6% participation; N-91 opened).' },
    { name: 'REPLAY-RB-2026-348', outcome: 'BIT-IDENTICAL', note: 'Panels 13-15 replay determinism 1,543 checks, 100% bit-identical (20th window under the confirmed mark); ASA drift +0.01 sigma contained; kill-switch heartbeats 5/5 nominal (median 1.6 s).' }
  ],
  regimes: [
    'EU AI Act (incl. Digital Omnibus (EU) 2026/1744 deferral tracking)', 'NIST AI RMF 1.0 / AI 600-1 (GenAI profile)', 'ISO/IEC 42001 (AIMS)',
    'Basel III/IV', 'SR 11-7', 'SR 26-2', 'DORA', 'NIS2', 'GDPR', 'MAS/HKMA FEAT', 'FCA SMCR & Consumer Duty',
    'HKMA Fintech 2030 AI2', 'SEC Rule 17a-4', 'FCRA/ECOA', 'ICGC/GASO', 'Interstellar AI Governance Accord', 'Galactic Treaty Framework'
  ],
  continuityProtocols: 'CP-001..CP-010 all GREEN (61st consecutive window)',
  alertLevel: 'GREEN (EL-1); compute governance BASELINE throughout the window',
  omegaGar: { cesi: '0.574', ucsi: '0.744', uci: '0.770', cds: '0.090', infinityPillar: '99%' }
};
