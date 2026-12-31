import { SealedDossier } from '../types/gien';

// Sealed fixture: GIEN-DOSSIER-2026-364 (window 2026-12-29 09:00 UTC -> 2026-12-30 09:00 UTC).
// Source of truth: GIEN_Daily_Dossier_2026-12-30.md (WP-217, PR #436, merged 2026-12-30 09:34:55Z).
// Filed at or after the 09:00 UTC window close. Wednesday normal edition.
// The sealed Tuesday close, GIEN-DOSSIER-2026-363 (WP-214, merged 2026-12-29 09:09Z), is in the evidence series and is not skipped.
// Values match the sealed Wednesday dossier. Simulated governance figures, not live telemetry.
// ML-DSA is labeled FIPS 204, per the standing WP-193 corrigendum. The dossier text itself says "primary".
export const DOSSIER_364: SealedDossier = {
  dossierId: 'GIEN-DOSSIER-2026-364',
  workPackage: 'WP-217 (PR #436, merged 2026-12-30 09:34:55Z)',
  window: '2026-12-29 09:00 UTC -> 2026-12-30 09:00 UTC (Wednesday normal: college votes 5/5; N-101 closed 99.6%; N-102 opened; no DRILL; DRILL-055 week remains CLOSED; 35th window under the confirmed 3 m 08 s / 3 m 07 s mark; zk-STARK Stage C build day 63; compute governance BASELINE whole window)',
  merkleRoot: '0x7c0d4dac35d99ab094406b56daf9919e4758fe92881e765cf108ee9b9efdc248',
  artefacts: 26,
  signatures: [
    { algorithm: 'ML-DSA-87 (FIPS 204)', value: '0x0fa5255ead4675d5267af5328f6564e7a577b99665b3cd18ffd33d9e627655a3' },
    { algorithm: 'Falcon-1024', value: '0xeaac011031e3e0856317a2a495b8d2ea2a857cf0d0a186b6249d55ee2af7e01e' },
    { algorithm: 'SLH-DSA (FIPS 205)', value: '0xbf248474ef61d580b9dd7d70f81326c60a1013c1da81c92d432d06db7afadfe7' }
  ],
  indices: [
    { key: 'S_sys', label: 'Systemic risk (S_sys)', value: '0.134', delta: '-0.001', band: 'GREEN', note: 'New epoch low.', evidenceId: 's_sys' },
    { key: 'G-SRI', label: 'Global systemic risk index', value: '21.7', delta: '-0.1', band: 'GREEN', note: 'New epoch low; 75th improving window of the last 76.', evidenceId: 'g_sri' },
    { key: 'C-SRI', label: 'Compliance-side risk', value: '12.1', delta: '-0.1', band: 'GREEN', note: 'Containment-side composite.', evidenceId: 'c_sri' },
    { key: 'G-SRI-VII', label: 'Phase VII readiness band', value: '24.3', delta: '-0.1', band: 'GREEN', note: 'Verification-and-integrity sub-index. Volatility band stable.', evidenceId: 'g_sri_vii' },
    { key: 'A-SRI', label: 'Alignment-side risk', value: '15.3', delta: '-0.1', band: 'GREEN', note: 'Alignment sub-index.', evidenceId: 'a_sri' },
    { key: 'P-SRI', label: 'Propagation risk', value: '10.6', delta: '-0.1', band: 'GREEN', note: 'Privacy sub-index.', evidenceId: 'p_sri' },
    { key: 'CGR-I', label: 'Constitutional-grade readiness', value: '15.1', delta: '-0.1', band: 'GREEN', note: 'Compute governance risk index.', evidenceId: 'cgr_i' },
    { key: 'CCR-I', label: 'Cryptographic governance readiness', value: '13.7', delta: '-0.1', band: 'GREEN', note: 'Constitutional compliance risk index.', evidenceId: 'ccr_i' },
    { key: 'p(doom)', label: 'Ensemble p(doom)', value: '0.05%', delta: 'HELD', band: 'GREEN', note: 'Held at the 0.05% kernel floor (floor reached in dossier-337; no further decrement claimed).', evidenceId: 'p_doom' },
    { key: 'p(doom)_kernel', label: 'Kernel density p(doom)', value: '0.05%', delta: '0.00 pp', band: 'GREEN', note: 'Kernel floor steady.', evidenceId: 'p_doom_kernel' },
    { key: 'DRIFT', label: 'Delta_drift', value: '0.0 sigma', delta: '0.0 sigma', band: 'GREEN', note: '62nd consecutive centered window.', evidenceId: 'drift' },
    { key: 'OSCAL', label: 'Delta_OSCAL', value: '+0 controls (rev 1165)', delta: 'nominal', band: 'GREEN', note: 'Catalog rev 1165 steady-state, no control-dictionary deltas.', evidenceId: 'oscal_drift' },
    { key: 'QUOTE', label: 'Evidence quote age', value: '12 h max', delta: 'within floor', band: 'GREEN', note: 'Freshest sealed exhibit quote 12 h old; inside the 19 h bound.' }
  ],
  domains: [
    { id: '01', name: 'Constitutional Attestation', status: 'GREEN', note: '77th consecutive GREEN window; TLA+ rev 1221 (91/91, +1 Wednesday steady-state operating invariant).' },
    { id: '02', name: 'Containment Envelope', status: 'GREEN', note: 'Included in the 77th all-GREEN domain window.' },
    { id: '03', name: 'Compute Governance', status: 'GREEN', note: 'BASELINE whole window; 35th consecutive drill-free window with zero ELEVATED excursions.' },
    { id: '04', name: 'Evidence & Sealing', status: 'GREEN', note: '26/26 artefacts sealed. Chain-linked to dossier-363 root 0xc2c89e4c75e39f3f36fac1de2e42a7f486f3fb92139bc805eef45743d86744c7.' },
    { id: '05', name: 'Identity & Keys', status: 'GREEN', note: 'vkFM key rotation steady.' },
    { id: '06', name: 'Model Provenance', status: 'GREEN', note: 'zkML records held (99.5%, p99 3.4 s); TEE 52/52 at 99.7% (45th window at or above 99.6%); ZTAI-02 76th closed window at 100%.' },
    { id: '07', name: 'Data & Retrieval Integrity', status: 'GREEN', note: 'Bit-identical replay discipline in force (REPLAY-RB-2026-364).' },
    { id: '08', name: 'Cross-Border Custody', status: 'GREEN', note: 'Included in the 77th all-GREEN domain window.' },
    { id: '09', name: 'Market Conduct & Fairness', status: 'GREEN', note: 'DI 0.952 (fresh Wednesday sampling, 77th compliant window, at or above 0.800).' },
    { id: '10', name: 'Long-Horizon Stewardship', status: 'GREEN', note: 'Omega-GAR restated; Infinity Pillar 99% held.' }
  ],
  drills: [
    { name: 'WEDNESDAY NORMAL (no DRILL this window)', outcome: 'BASELINE', note: 'College votes 5/5. N-101 closed at 99.6%; N-102 opened at 09:15 UTC. No DRILL (Wednesday cadence). DRILL-055 week remains CLOSED. 35th window under the confirmed 3 m 08 s / 3 m 07 s reference mark.' },
    { name: 'REPLAY-RB-2026-364', outcome: 'BIT-IDENTICAL', note: 'Panels 13-15 replay determinism 1,588 checks, 100% bit-identical (35th window under the confirmed mark); ASA drift +0.01 sigma contained; kill-switch heartbeats 5/5 nominal (median 1.6 s).' }
  ],
  regimes: [
    'EU AI Act (incl. Digital Omnibus (EU) 2026/1744 deferral tracking)', 'NIST AI RMF 1.0 / AI 600-1 (GenAI profile)', 'ISO/IEC 42001 (AIMS)',
    'Basel III/IV', 'SR 11-7', 'SR 26-2', 'DORA', 'NIS2', 'GDPR', 'MAS/HKMA FEAT', 'FCA SMCR & Consumer Duty',
    'HKMA Fintech 2030 AI2', 'SEC Rule 17a-4', 'FCRA/ECOA', 'ICGC/GASO', 'Interstellar AI Governance Accord', 'Galactic Treaty Framework'
  ],
  continuityProtocols: 'CP-001..CP-010 all GREEN (76th consecutive window)',
  alertLevel: 'GREEN (EL-1); compute governance BASELINE throughout the window',
  omegaGar: { cesi: '0.589', ucsi: '0.759', uci: '0.785', cds: '0.075', infinityPillar: '99%' }
};
