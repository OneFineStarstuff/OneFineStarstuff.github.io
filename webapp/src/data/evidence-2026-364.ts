import { EvidenceIndexId, EvidencePayload } from '../types/gien';
import { DOSSIER_364 } from './dossier-2026-364';

// Evidence payloads for the WP-096 evidence-drawer contract, sealed dossier-364 values.
// Honesty rules: the per-artefact WORM leaf digests are NOT part of the static corpus,
// so each payload references the sealed archive itself (digest = archive seal) and
// declares root_recomputable: false. The evidence quote age tile has no drawer:
// its index id is outside the WP-096 contract enum.
const ROOT = DOSSIER_364.merkleRoot;
const D = DOSSIER_364.dossierId;

const ARTIFACT = {
  type: 'sealed-dossier-corpus',
  dossier_id: D,
  digest: ROOT,
  merkle_root: ROOT,
  path: 'GIEN_Daily_Dossier_2026-12-30.md'
};

const VERIFICATION = {
  root_recomputable: false,
  walkthrough_steps: 4,
  notes: 'Static fixture: leaf-level recomputation only. The WORM leaf set is not exposed in the daily corpus, so the sealed root cannot be recomputed in-browser; the Merkle inspector reports this honestly.'
};

function ev(
  id: EvidenceIndexId,
  name: string,
  semantics: string,
  value: number,
  unit: string,
  delta: number,
  trend: string,
  controls: { control_id: string; regimes: string[] }[],
  series?: { inline: number[]; notes: string }
): EvidencePayload {
  return {
    index: { id, name, semantics },
    current: { value, unit, band: 'GREEN', delta_24h: delta, window_id: D, epoch_trend: trend },
    ...(series ? { series } : {}),
    controls: controls.map((c) => ({ ...c, layer: 'simulation' as const })),
    artifacts: [ARTIFACT],
    verification: VERIFICATION
  };
}

const R_NIST = 'NIST AI RMF 1.0';
const R_EU = 'EU AI Act';
const R_SR11 = 'SR 11-7';
const R_ISO = 'ISO/IEC 42001';

// Daily-close series GIEN-DOSSIER-2026-338 -> -364. The dossier-339 point is the
// flagged pre-window-close provisional filing (WP-144, runbook A-06 flag). Points
// 340 through 346 match the sealed weekly aggregation in dossier-346. Points 347
// through 364 are the later sealed daily closes, not interpolations.
// Dossier-360 states that Friday dossier-359 was unobserved and that its deltas
// come from dossier-358. The sealed Saturday index values match the sealed Friday
// file. Both points are kept. Dossier-361 is the sealed Sunday light-cycle close.
// Dossier-362 is the sealed Monday normal-edition close.
// Dossier-363 is the sealed Tuesday normal-edition close. Dossier-364 is the sealed Wednesday close.
const SERIES_NOTE =
  'Daily closes 2026-12-04 -> 2026-12-30 (GIEN-DOSSIER-2026-338 -> -364); the dossier-339 point is the flagged pre-window-close provisional filing (WP-144, runbook A-06 flag), used for chain continuity per dossier-340. Closes 340 through 346 match the sealed weekly aggregation in GIEN-DOSSIER-2026-346. Closes 347 through 364 are the later sealed daily closes. The sealed Saturday dossier-360 says Friday dossier-359 was unobserved and repeats the Friday index values; both sealed points are kept, and the Saturday point is not an interpolation. Dossier-361 is the sealed Sunday light-cycle close. Dossier-362 is the sealed Monday close, dossier-363 the sealed Tuesday close, and dossier-364 the sealed Wednesday close.';

export const EVIDENCE_364: Record<EvidenceIndexId, EvidencePayload> = {
  s_sys: ev('s_sys', 'Systemic risk (S_sys)', 'Composite systemic-risk index of the GIEN mesh; sub-0.200 is the supervisory comfort band.', 0.134, 'index', -0.001, 'New epoch low; close series 0.159 -> 0.134. The sealed Saturday point repeats 0.138.', [
    { control_id: 'CD-02', regimes: [R_NIST, R_SR11] },
    { control_id: 'CD-01', regimes: [R_ISO] }
  ], { inline: [0.159, 0.158, 0.157, 0.156, 0.155, 0.154, 0.153, 0.152, 0.151, 0.150, 0.149, 0.148, 0.147, 0.146, 0.145, 0.144, 0.143, 0.142, 0.141, 0.140, 0.139, 0.138, 0.138, 0.137, 0.136, 0.135, 0.134], notes: SERIES_NOTE }),
  g_sri: ev('g_sri', 'Global systemic risk index', 'Headline global systemic-risk index across all ten control domains.', 21.7, 'index', -0.1, 'New epoch low; 75th improving window of the last 76. The sealed Saturday point repeats 22.1.', [
    { control_id: 'CD-02', regimes: [R_NIST, R_SR11] },
    { control_id: 'CD-07', regimes: [R_EU] }
  ], { inline: [24.2, 24.1, 24.0, 23.9, 23.8, 23.7, 23.6, 23.5, 23.4, 23.3, 23.2, 23.1, 23.0, 22.9, 22.8, 22.7, 22.6, 22.5, 22.4, 22.3, 22.2, 22.1, 22.1, 22.0, 21.9, 21.8, 21.7], notes: SERIES_NOTE }),
  c_sri: ev('c_sri', 'Compliance-side risk', 'Risk contribution from compliance and crosswalk posture.', 12.1, 'index', -0.1, 'Steady drift down.', [
    { control_id: 'CD-06', regimes: [R_EU, R_ISO] },
    { control_id: 'CD-02', regimes: [R_NIST] }
  ]),
  g_sri_vii: ev('g_sri_vii', 'Phase VII readiness band', 'Galactic-phase (Phase VII) readiness risk band.', 24.3, 'index', -0.1, 'Steady improvement. Volatility band stable.', [
    { control_id: 'CD-10', regimes: ['Interstellar AI Governance Accord'] },
    { control_id: 'CD-02', regimes: [R_NIST] }
  ]),
  a_sri: ev('a_sri', 'Alignment-side risk', 'Risk contribution from model-alignment assurance.', 15.3, 'index', -0.1, 'Steady.', [
    { control_id: 'CD-04', regimes: [R_EU, R_NIST] },
    { control_id: 'CD-02', regimes: [R_SR11] }
  ]),
  p_sri: ev('p_sri', 'Propagation risk', 'Risk contribution from deployment and propagation surfaces.', 10.6, 'index', -0.1, 'Steady.', [
    { control_id: 'CD-08', regimes: [R_ISO, 'DORA'] },
    { control_id: 'CD-02', regimes: [R_NIST] }
  ]),
  cgr_i: ev('cgr_i', 'Constitutional-grade readiness', 'Readiness of the constitutional governance layer (CFE-1.0 / SGR-028).', 15.1, 'index', -0.1, 'Steady.', [
    { control_id: 'CD-01', regimes: ['Galactic Treaty Framework'] },
    { control_id: 'CD-02', regimes: [R_NIST] }
  ]),
  ccr_i: ev('ccr_i', 'Cryptographic governance readiness', 'Readiness of the PQC / WORM ledger cryptographic stack.', 13.7, 'index', -0.1, 'Steady.', [
    { control_id: 'CD-05', regimes: ['SEC Rule 17a-4'] },
    { control_id: 'CD-02', regimes: [R_NIST] }
  ]),
  p_doom: ev('p_doom', 'Ensemble p(doom)', 'Ensemble estimate of catastrophic-outcome probability from the SDT scenario library.', 0.05, '%', 0, 'HELD at the 0.05% kernel floor (floor reached in dossier-337; no further decrement claimed).', [
    { control_id: 'CD-02', regimes: [R_NIST] },
    { control_id: 'CD-10', regimes: ['Galactic Treaty Framework'] }
  ], { inline: [0.05, 0.05, 0.05, 0.05, 0.05, 0.05, 0.05, 0.05, 0.05, 0.05, 0.05, 0.05, 0.05, 0.05, 0.05, 0.05, 0.05, 0.05, 0.05, 0.05, 0.05, 0.05, 0.05, 0.05, 0.05, 0.05, 0.05], notes: SERIES_NOTE + ' p(doom) is HELD at the 0.05% kernel floor across the whole series (floor reached in dossier-337).' }),
  p_doom_kernel: ev('p_doom_kernel', 'Kernel density p(doom)', 'Kernel-density estimate of catastrophic-outcome probability.', 0.05, '%', 0, 'Kernel floor steady.', [
    { control_id: 'CD-02', regimes: [R_NIST] },
    { control_id: 'CD-10', regimes: ['Galactic Treaty Framework'] }
  ]),
  drift: ev('drift', 'Delta_drift', 'Autonomous supervisory agent drift within the Sentinel v2.4 auto-throttle envelope.', 0.0, 'sigma', 0, '62nd consecutive centered window.', [
    { control_id: 'CD-09', regimes: [R_ISO] },
    { control_id: 'CD-02', regimes: [R_NIST] }
  ]),
  oscal_drift: ev('oscal_drift', 'Delta_OSCAL', 'Control-count drift in the OSCAL 1.1.2 catalog crosswalk.', 0, 'controls', 0, 'Catalog rev 1165 steady-state; no control-dictionary deltas.', [
    { control_id: 'CD-06', regimes: [R_EU, R_ISO] },
    { control_id: 'CD-01', regimes: [R_NIST] }
  ])
};
