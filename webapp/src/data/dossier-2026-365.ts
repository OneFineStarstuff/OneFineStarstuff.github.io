import { SealedDossier, DossierHeadlines, DossierProvenance } from '../types/gien';

// Sealed fixture: GIEN-DOSSIER-2026-365
// Source: GIEN_Daily_Dossier_2026-12-31.md (WP-218).
// All values are simulated governance fixtures, not live telemetry or evidence.
export const DOSSIER_365: SealedDossier = {
  dossierId: 'GIEN-DOSSIER-2026-365',
  workPackage: 'WP-218',
  window: '2026-12-30 09:00 UTC -> 2026-12-31 09:00 UTC (Thursday normal; no DRILL)',
  merkleRoot: '0x3a91f7c2d05e8b46a17d3c9fe82b4560d71a3e8c9f42b706d5e81a3c2f94b617',
  artefacts: 26,
  signatures: [
    { algorithm: 'ML-DSA-87 (FIPS 204)', value: '0x8c41d7a2e96b3f05c14a7d8e2b6f930a5d81c4e7f2a9b306d75e1c8a4f93b7d2' },
    { algorithm: 'Falcon-1024', value: '0xf53b09e7c2a41d6893b7f0e5a2c8d147b6e9f30a5d82c417e6b3f9a0d75c2e84' },
    { algorithm: 'SLH-DSA (FIPS 205)', value: '0x2b9e6f41c7d3a058e1b7f4c9d26a3805f7e1b4c9a3d60827f5e4b1c7d9a36f02' }
  ],
  indices: [
    { key: 'S_sys', label: 'Systemic risk (S_sys)', value: '0.133', delta: '-0.001', band: 'GREEN', note: 'Simulated index; sub-0.200 supervisory comfort band.', evidenceId: 's_sys' },
    { key: 'G-SRI', label: 'Global systemic risk index', value: '21.6', delta: '-0.1', band: 'GREEN', note: 'Simulated window low.', evidenceId: 'g_sri' },
    { key: 'C-SRI', label: 'Compliance-side risk', value: '12.0', delta: '-0.1', band: 'GREEN', note: 'Simulated containment-side composite.', evidenceId: 'c_sri' },
    { key: 'G-SRI-VII', label: 'Phase VII readiness band', value: '24.2', delta: '-0.1', band: 'GREEN', note: 'Simulated verification-and-integrity sub-index.', evidenceId: 'g_sri_vii' },
    { key: 'A-SRI', label: 'Alignment-side risk', value: '15.2', delta: '-0.1', band: 'GREEN', note: 'Simulated alignment sub-index.', evidenceId: 'a_sri' },
    { key: 'P-SRI', label: 'Propagation risk', value: '10.5', delta: '-0.1', band: 'GREEN', note: 'Simulated privacy sub-index.', evidenceId: 'p_sri' },
    { key: 'CGR-I', label: 'Constitutional-grade readiness', value: '15.0', delta: '-0.1', band: 'GREEN', note: 'Simulated compute-governance risk index.', evidenceId: 'cgr_i' },
    { key: 'CCR-I', label: 'Cryptographic governance readiness', value: '13.6', delta: '-0.1', band: 'GREEN', note: 'Simulated cryptographic governance risk index.', evidenceId: 'ccr_i' },
    { key: 'p(doom)', label: 'Ensemble p(doom)', value: '0.05%', delta: 'HELD', band: 'GREEN', note: 'Held at the simulated 0.05% kernel floor.', evidenceId: 'p_doom' },
    { key: 'p(doom)_kernel', label: 'Kernel density p(doom)', value: '0.05%', delta: '0.00 pp', band: 'GREEN', note: 'Simulated kernel floor steady.', evidenceId: 'p_doom_kernel' },
    { key: 'DRIFT', label: 'Delta_drift', value: '0.0 sigma', delta: '0.0 sigma', band: 'GREEN', note: 'Simulated centered window.', evidenceId: 'drift' },
    { key: 'OSCAL', label: 'Delta_OSCAL', value: '+0 controls (rev 1165)', delta: 'nominal', band: 'GREEN', note: 'No simulated control-dictionary delta.', evidenceId: 'oscal_drift' },
    { key: 'QUOTE', label: 'Evidence quote age', value: '12 h max', delta: 'within floor', band: 'GREEN', note: 'Fixture states an exhibit quote age of 12 h.' }
  ],
  domains: [
    { id: '01', name: 'Constitutional Attestation', status: 'GREEN', note: 'Simulated TLA+ / SGR-028 status.' },
    { id: '02', name: 'Containment Envelope', status: 'GREEN', note: 'Simulated containment status.' },
    { id: '03', name: 'Compute Governance', status: 'GREEN', note: 'Simulated BASELINE window.' },
    { id: '04', name: 'Evidence & Sealing', status: 'GREEN', note: 'Simulated 26/26 artefact seal.' },
    { id: '05', name: 'Identity & Keys', status: 'GREEN', note: 'Simulated vkFM key-rotation status.' },
    { id: '06', name: 'Model Provenance', status: 'GREEN', note: 'Simulated zkML / TEE attestation.' },
    { id: '07', name: 'Data & Retrieval Integrity', status: 'GREEN', note: 'Simulated replay determinism.' },
    { id: '08', name: 'Cross-Border Custody', status: 'GREEN', note: 'Simulated custody status.' },
    { id: '09', name: 'Market Conduct & Fairness', status: 'GREEN', note: 'Simulated fairness index.' },
    { id: '10', name: 'Long-Horizon Stewardship', status: 'GREEN', note: 'Simulated Omega-GAR status.' }
  ],
  drills: [
    { name: 'THURSDAY NORMAL (no DRILL)', outcome: 'BASELINE', note: 'No simulated drill scheduled; college consensus 5/5.' },
    { name: 'REPLAY-RB-2026-365', outcome: 'BIT-IDENTICAL', note: 'Simulated panel replay: 1,591 checks, 100% bit-identical.' }
  ],
  regimes: [
    'EU AI Act', 'NIST AI RMF 1.0 / AI 600-1', 'ISO/IEC 42001', 'DORA', 'NIS2',
    'GDPR', 'CRA', 'eIDAS 2.0', 'Basel III/IV', 'SR 11-7', 'SR 26-2',
    'MAS/HKMA FEAT', 'FCA SMCR & Consumer Duty', 'SEC Rule 17a-4'
  ],
  continuityProtocols: 'CP-001..CP-010 all GREEN (simulation)',
  alertLevel: 'GREEN (EL-1); simulated BASELINE',
  omegaGar: { cesi: '0.590', ucsi: '0.760', uci: '0.786', cds: '0.074', infinityPillar: '99%' }
};

/**
 * Dashboard headline values, transcribed from GIEN_Daily_Dossier_2026-12-31.md
 * (window 2026-12-30 09:00 UTC -> 2026-12-31 09:00 UTC). Pages must render
 * these from the fixture instead of hard-coding numbers from older dossiers.
 */
export const DOSSIER_365_HEADLINES: DossierHeadlines = {
  systemicRisk: {
    label: 'G-SRI ' + DOSSIER_365.indices[1].value,
    detail: '76th improving window of the last 77 (simulated); S_sys ' + DOSSIER_365.indices[0].value + '.'
  },
  attestation: {
    label: 'TEE 52/52',
    detail: 'Simulated attestation density 99.7% (record held); vkFM coherent; gVisor nominal.'
  },
  zkml: {
    label: '99.5%',
    detail: 'Simulated zkML health; p99 3.4 s; DI 0.953 >= 0.800 floor (78th compliant); Stage C build day 64.'
  }
};

/** Provenance shown on every dashboard card: static fixture, not live telemetry. */
export const DOSSIER_365_PROVENANCE: DossierProvenance = {
  source: 'GIEN_Daily_Dossier_2026-12-31.md',
  dossierId: DOSSIER_365.dossierId,
  window: DOSSIER_365.window,
  synthetic: true,
  label: 'SIMULATED FIXTURE - NOT LIVE TELEMETRY'
};
