import { EvidencePayload } from '../types/gien';
import { DOSSIER_2027_002 } from './dossier-2027-002';
import { EVIDENCE_2027_001 } from './evidence-2027-001';

const ARTIFACT = {
  type: 'sealed-dossier-corpus',
  dossier_id: DOSSIER_2027_002.dossierId,
  digest: DOSSIER_2027_002.merkleRoot,
  merkle_root: DOSSIER_2027_002.merkleRoot,
  path: 'GIEN_Daily_Dossier_2027-01-02.md'
};

const NOT_RESTATED =
  'Not restated in GIEN-DOSSIER-2027-002. Friday sealed value retained. Not a new Saturday observation.';
const SERIES_NOTE =
  'Daily closes GIEN-DOSSIER-2026-338 -> GIEN-DOSSIER-2027-002. The dossier-339 point remains the flagged pre-window-close provisional filing. Dossier-2027-002 appends the sealed Saturday close. S_sys uses the sealed values 0.132 then 0.131; the printed Saturday delta of -0.1 is not the series step.';

const APPENDED: Partial<Record<keyof typeof EVIDENCE_2027_001, number[]>> = {
  s_sys: [0.131],
  g_sri: [21.4],
  p_doom: [0.05]
};

function with002(
  id: keyof typeof EVIDENCE_2027_001,
  value: number,
  unit: string,
  delta: number,
  trend: string
): EvidencePayload {
  const base = EVIDENCE_2027_001[id];
  const extra = APPENDED[id];
  const series = base.series?.inline
    ? {
        ...base.series,
        inline: extra ? [...base.series.inline, ...extra] : base.series.inline,
        notes: id === 'p_doom'
          ? SERIES_NOTE + ' p(doom) is HELD at the 0.05% kernel floor (floor reached in dossier-337).'
          : SERIES_NOTE
      }
    : base.series;
  return {
    ...base,
    current: {
      ...base.current,
      value,
      unit,
      delta_24h: delta,
      window_id: DOSSIER_2027_002.dossierId,
      epoch_trend: trend
    },
    ...(series ? { series } : {}),
    controls: base.controls.map((control) => ({ ...control, layer: 'simulation' as const })),
    artifacts: [ARTIFACT]
  };
}

export const EVIDENCE_2027_002: Record<keyof typeof EVIDENCE_2027_001, EvidencePayload> = {
  ...EVIDENCE_2027_001,
  s_sys: with002('s_sys', 0.131, 'index', -0.001, 'Sealed 0.131. Printed checklist delta -0.1 does not match the step from 0.132.'),
  g_sri: with002('g_sri', 21.4, 'index', -0.1, 'New epoch low; 78th improving window of the last 79.'),
  c_sri: with002('c_sri', 11.9, 'index', 0, NOT_RESTATED),
  g_sri_vii: with002('g_sri_vii', 24.1, 'index', 0, NOT_RESTATED),
  a_sri: with002('a_sri', 15.1, 'index', 0, NOT_RESTATED),
  p_sri: with002('p_sri', 10.4, 'index', 0, NOT_RESTATED),
  cgr_i: with002('cgr_i', 14.9, 'index', 0, NOT_RESTATED),
  ccr_i: with002('ccr_i', 13.5, 'index', 0, NOT_RESTATED),
  p_doom: with002('p_doom', 0.05, '%', 0, 'HELD at the 0.05% kernel floor.'),
  p_doom_kernel: with002('p_doom_kernel', 0.05, '%', 0, 'Kernel floor steady.'),
  drift: with002('drift', 0.0, 'sigma', 0, '65th consecutive centered window.'),
  oscal_drift: with002('oscal_drift', 0, 'controls', 0, 'Delta 0 at rev 1165. Crosswalk remains OSCAL 1.1.2.')
};
