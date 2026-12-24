import { SealedDossier } from '../types/gien';

// Sealed fixture: GIEN-DOSSIER-2026-358 (window 2026-12-23 09:00 UTC -> 2026-12-24 09:00 UTC).
// Source of truth: GIEN_Daily_Dossier_2026-12-24.md (WP-202, PR #412, merged 2026-12-24 09:40:38Z).
// The Wednesday close (GIEN-DOSSIER-2026-357, WP-200, merged 2026-12-23 09:48:45Z) is in the evidence series, not a separate fixture.
// Values match the sealed dossier. Simulated governance figures, not live telemetry.
// ML-DSA is labeled FIPS 204, per the standing WP-193 corrigendum. The dossier text itself says "primary".
export const DOSSIER_358: SealedDossier = {
  dossierId: 'GIEN-DOSSIER-2026-358',
  workPackage: 'WP-202 (PR #412, merged 2026-12-24 09:40:38Z)',
  window: '2026-12-23 09:00 UTC -> 2026-12-24 09:00 UTC (Thursday normal edition: college votes 5/5; no DRILL scheduled; DRILL-055 week remains CLOSED; reference mark confirmed at 3 m 08 s / 3 m 07 s; 30th window under the confirmed mark; zk-STARK Stage C build day 57; compute governance BASELINE whole window)',
  merkleRoot: '0x553525a3990f2fc47c8683a8f4c9133bea92d5af86a536bee655be22a0abeec1',
  artefacts: 26,
  signatures: [
    { algorithm: 'ML-DSA-87 (FIPS 204)', value: '0xb779046a948244c2cd3f03c5b94c074615d8bed410cb31bd10d9ee09007cd0c7' },
    { algorithm: 'Falcon-1024', value: '0xd75900132d006fe8c10d017d26629dd87da03727f0fe88c0bbbbb59a475a63ed' },
    { algorithm: 'SLH-DSA (FIPS 205)', value: '0x5c013f3111653c1d4995033c7e0ad93652c0dae460954dd53514c934910e37d2' }
  ],
  indices: [
    { key: 'S_sys', label: 'Systemic risk (S_sys)', value: '0.139', delta: '-0.001', band: 'GREEN', note: 'New epoch low.', evidenceId: 's_sys' },
    { key: 'G-SRI', label: 'Global systemic risk index', value: '22.2', delta: '-0.1', band: 'GREEN', note: 'New epoch low; 70th improving window of the last 71.', evidenceId: 'g_sri' },
    { key: 'C-SRI', label: 'Compliance-side risk', value: '12.6', delta: '-0.1', band: 'GREEN', note: 'Containment-side composite.', evidenceId: 'c_sri' },
    { key: 'G-SRI-VII', label: 'Phase VII readiness band', value: '24.8', delta: '-0.1', band: 'GREEN', note: 'Verification-and-integrity sub-index. Volatility band stable.', evidenceId: 'g_sri_vii' },
    { key: 'A-SRI', label: 'Alignment-side risk', value: '15.8', delta: '-0.1', band: 'GREEN', note: 'Alignment sub-index.', evidenceId: 'a_sri' },
    { key: 'P-SRI', label: 'Propagation risk', value: '11.1', delta: '-0.1', band: 'GREEN', note: 'Privacy sub-index.', evidenceId: 'p_sri' },
    { key: 'CGR-I', label: 'Constitutional-grade readiness', value: '15.6', delta: '-0.1', band: 'GREEN', note: 'Compute governance risk index.', evidenceId: 'cgr_i' },
    { key: 'CCR-I', label: 'Cryptographic governance readiness', value: '14.2', delta: '-0.1', band: 'GREEN', note: 'Constitutional compliance risk index.', evidenceId: 'ccr_i' },
    { key: 'p(doom)', label: 'Ensemble p(doom)', value: '0.05%', delta: 'HELD', band: 'GREEN', note: 'Held at the 0.05% kernel floor (floor reached in dossier-337; no further decrement claimed).', evidenceId: 'p_doom' },
    { key: 'p(doom)_kernel', label: 'Kernel density p(doom)', value: '0.05%', delta: '0.00 pp', band: 'GREEN', note: 'Kernel floor steady.', evidenceId: 'p_doom_kernel' },
    { key: 'DRIFT', label: 'Delta_drift', value: '0.0 sigma', delta: '0.0 sigma', band: 'GREEN', note: '57th consecutive centered window.', evidenceId: 'drift' },
    { key: 'OSCAL', label: 'Delta_OSCAL', value: '+0 controls (rev 1165)', delta: 'nominal', band: 'GREEN', note: 'Catalog rev 1165 steady-state, no control-dictionary deltas.', evidenceId: 'oscal_drift' },
    { key: 'QUOTE', label: 'Evidence quote age', value: '12 h max', delta: 'within floor', band: 'GREEN', note: 'Freshest sealed exhibit quote 12 h old; inside the 19 h bound.' }
  ],
  domains: [
    { id: '01', name: 'Constitutional Attestation', status: 'GREEN', note: '72nd consecutive GREEN window; TLA+ rev 1217 (87/87).' },
    { id: '02', name: 'Containment Envelope', status: 'GREEN', note: 'Steady.' },
    { id: '03', name: 'Compute Governance', status: 'GREEN', note: 'BASELINE whole window; 30th consecutive drill-free window with zero ELEVATED excursions.' },
    { id: '04', name: 'Evidence & Sealing', status: 'GREEN', note: '26/26 artefacts sealed. Chain-linked to dossier-357 root 0x7901a78013bd8200314c8a407d368d007d3038004e980800792b98006fdfe800.' },
    { id: '05', name: 'Identity & Keys', status: 'GREEN', note: 'vkFM key rotation stable.' },
    { id: '06', name: 'Model Provenance', status: 'GREEN', note: 'zkML records held (99.5%, p99 3.4 s); TEE 52/52 at 99.7% (40th window at or above 99.6%); ZTAI-02 71st closed window at 100%.' },
    { id: '07', name: 'Data & Retrieval Integrity', status: 'GREEN', note: 'Bit-identical replay discipline in force (REPLAY-RB-2026-358).' },
    { id: '08', name: 'Cross-Border Custody', status: 'GREEN', note: 'Steady.' },
    { id: '09', name: 'Market Conduct & Fairness', status: 'GREEN', note: 'DI 0.948 compliant (73rd compliant window, fresh Thursday sampling, at or above 0.800).' },
    { id: '10', name: 'Long-Horizon Stewardship', status: 'GREEN', note: 'Omega-GAR steady; Infinity Pillar 99% held.' }
  ],
  drills: [
    { name: 'CONFIRMED-MARK STEADY STATE (no DRILL this window)', outcome: 'BASELINE', note: 'No DRILL executed (Thursday cadence); DRILL-055 week remains CLOSED; 30th window under the confirmed 3 m 08 s / 3 m 07 s reference mark. College votes 5/5 (N-98 closed at 99.6% participation; N-99 opened).' },
    { name: 'REPLAY-RB-2026-358', outcome: 'BIT-IDENTICAL', note: 'Panels 13-15 replay determinism 1,573 checks, 100% bit-identical (30th window under the confirmed mark); ASA drift +0.01 sigma contained; kill-switch heartbeats 5/5 nominal (median 1.6 s).' }
  ],
  regimes: [
    'EU AI Act (incl. Digital Omnibus (EU) 2026/1744 deferral tracking)', 'NIST AI RMF 1.0 / AI 600-1 (GenAI profile)', 'ISO/IEC 42001 (AIMS)',
    'Basel III/IV', 'SR 11-7', 'SR 26-2', 'DORA', 'NIS2', 'GDPR', 'MAS/HKMA FEAT', 'FCA SMCR & Consumer Duty',
    'HKMA Fintech 2030 AI2', 'SEC Rule 17a-4', 'FCRA/ECOA', 'ICGC/GASO', 'Interstellar AI Governance Accord', 'Galactic Treaty Framework'
  ],
  continuityProtocols: 'CP-001..CP-010 all GREEN (71st consecutive window)',
  alertLevel: 'GREEN (EL-1); compute governance BASELINE throughout the window',
  omegaGar: { cesi: '0.584', ucsi: '0.754', uci: '0.780', cds: '0.080', infinityPillar: '99%' }
};
