import { EvidencePayload } from '../types/gien';
import { DOSSIER_365 } from './dossier-2026-365';
import { EVIDENCE_364 } from './evidence-2026-364';

const ARTIFACT = {
  type: 'sealed-dossier-corpus',
  dossier_id: DOSSIER_365.dossierId,
  digest: DOSSIER_365.merkleRoot,
  merkle_root: DOSSIER_365.merkleRoot,
  path: 'GIEN_Daily_Dossier_2026-12-31.md'
};

function with365(id: keyof typeof EVIDENCE_364, value: number, unit: string, delta: number): EvidencePayload {
  const base = EVIDENCE_364[id];
  return {
    ...base,
    current: { ...base.current, value, unit, delta_24h: delta, window_id: DOSSIER_365.dossierId },
    controls: base.controls.map((control) => ({ ...control, layer: 'simulation' as const })),
    artifacts: [ARTIFACT]
  };
}

export const EVIDENCE_365: Record<keyof typeof EVIDENCE_364, EvidencePayload> = {
  ...EVIDENCE_364,
  s_sys: with365('s_sys', 0.133, 'index', -0.001),
  g_sri: with365('g_sri', 21.6, 'index', -0.1),
  c_sri: with365('c_sri', 12.0, 'index', -0.1),
  g_sri_vii: with365('g_sri_vii', 24.2, 'index', -0.1),
  a_sri: with365('a_sri', 15.2, 'index', -0.1),
  p_sri: with365('p_sri', 10.5, 'index', -0.1),
  cgr_i: with365('cgr_i', 15.0, 'index', -0.1),
  ccr_i: with365('ccr_i', 13.6, 'index', -0.1),
  p_doom: with365('p_doom', 0.05, '%', 0),
  p_doom_kernel: with365('p_doom_kernel', 0.05, '%', 0),
  drift: with365('drift', 0.0, 'sigma', 0),
  oscal_drift: with365('oscal_drift', 0, 'controls', 0)
};
