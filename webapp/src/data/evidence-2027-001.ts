import { EvidencePayload } from '../types/gien';
import { DOSSIER_2027_001 } from './dossier-2027-001';
import { EVIDENCE_365 } from './evidence-2026-365';

const ARTIFACT = {
  type: 'sealed-dossier-corpus',
  dossier_id: DOSSIER_2027_001.dossierId,
  digest: DOSSIER_2027_001.merkleRoot,
  merkle_root: DOSSIER_2027_001.merkleRoot,
  path: 'GIEN_Daily_Dossier_2027-01-01.md'
};

// The 364 inline series stops at the Wednesday close. The Thursday close
// (GIEN-DOSSIER-2026-365) and this Friday close are both sealed and are appended
// here. They are not interpolations. The dossier-339 point stays the flagged
// pre-window-close provisional filing.
const SERIES_NOTE =
  'Daily closes GIEN-DOSSIER-2026-338 -> GIEN-DOSSIER-2027-001. The dossier-339 point is the flagged pre-window-close provisional filing (WP-144, runbook A-06 flag). The sealed Saturday dossier-360 repeats the Friday index values and says Friday was unobserved; both sealed points stay. Dossier-365 and dossier-2027-001 are the sealed Thursday and Friday closes appended after the Wednesday close.';

const APPENDED: Partial<Record<keyof typeof EVIDENCE_365, number[]>> = {
  s_sys: [0.133, 0.132],
  g_sri: [21.6, 21.5],
  p_doom: [0.05, 0.05]
};

function with001(id: keyof typeof EVIDENCE_365, value: number, unit: string, delta: number): EvidencePayload {
  const base = EVIDENCE_365[id];
  const extra = APPENDED[id];
  const series = base.series?.inline
    ? {
        ...base.series,
        inline: extra ? [...base.series.inline, ...extra] : base.series.inline,
        notes: id === 'p_doom'
          ? SERIES_NOTE + ' p(doom) is HELD at the 0.05% kernel floor across the whole series (floor reached in dossier-337).'
          : SERIES_NOTE
      }
    : base.series;
  return {
    ...base,
    current: { ...base.current, value, unit, delta_24h: delta, window_id: DOSSIER_2027_001.dossierId },
    ...(series ? { series } : {}),
    controls: base.controls.map((control) => ({ ...control, layer: 'simulation' as const })),
    artifacts: [ARTIFACT]
  };
}

export const EVIDENCE_2027_001: Record<keyof typeof EVIDENCE_365, EvidencePayload> = {
  ...EVIDENCE_365,
  s_sys: with001('s_sys', 0.132, 'index', -0.001),
  g_sri: with001('g_sri', 21.5, 'index', -0.1),
  c_sri: with001('c_sri', 11.9, 'index', -0.1),
  g_sri_vii: with001('g_sri_vii', 24.1, 'index', -0.1),
  a_sri: with001('a_sri', 15.1, 'index', -0.1),
  p_sri: with001('p_sri', 10.4, 'index', -0.1),
  cgr_i: with001('cgr_i', 14.9, 'index', -0.1),
  ccr_i: with001('ccr_i', 13.5, 'index', -0.1),
  p_doom: with001('p_doom', 0.05, '%', 0),
  p_doom_kernel: with001('p_doom_kernel', 0.05, '%', 0),
  drift: with001('drift', 0.0, 'sigma', 0),
  oscal_drift: with001('oscal_drift', 0, 'controls', 0)
};
