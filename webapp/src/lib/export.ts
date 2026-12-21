/**
 * M4 (WP-110): regulator-ready export utilities for the GIEN supervisory console.
 * CSV and JSON are produced natively; PDF uses jsPDF, lazy-loaded so the core
 * bundle keeps working without it.
 *
 * WP-176: watermark coverage and provenance refresh. WP-179, WP-188, and WP-199 point the same
 * export provenance at the sealed dossier fixture (currently dossier-2026-355). CSV carries the
 * full metadata block plus the disclaimer, and every PDF page carries a
 * diagonal SIMULATED DATA - NOT EVIDENCE watermark.
 *
 * Honesty model: exports are renderings of the sealed dossier corpus and carry
 * the fictional-simulation disclaimer plus the sealed Merkle root reference.
 * They are NOT evidence: every conformance claim in a regulator-ready export
 * must link an artefact digest (WP-096 evidence contract).
 *
 * Role-gating: supervisor exports carry bands and outcomes only; engineer and
 * educational exports add the full notes from the sealed corpus.
 */
import { REGIMES } from '../data/regimes';
import { DRILLS } from '../data/drills';
import { DOSSIER_355 } from '../data/dossier-2026-355';
import { Role } from '../types/gien';

export const EXPORT_DISCLAIMER =
  'DEMONSTRATION DATA. GIEN, Omni-Sentinel, all indices, drills, filings, signatures and ' +
  'cryptographic references are simulated. This export is not legal advice, evidence of control ' +
  'operation, a compliance determination, a certification or a regulator filing/acceptance.';

/** Per-page PDF watermark text (WP-176). */
export const PDF_WATERMARK = 'SIMULATED DATA - NOT EVIDENCE';

/** Sealed corpus provenance, sourced from the sealed dossier-2026-355 fixture (WP-199). */
const SOURCE_DOSSIER = DOSSIER_355.dossierId;
const SOURCE_MERKLE_ROOT = DOSSIER_355.merkleRoot;

export interface ExportDataset {
  /** File stem without extension, e.g. gien-compliance-2026-355. */
  name: string;
  title: string;
  columns: string[];
  rows: string[][];
  meta: Record<string, string>;
  disclaimer: string;
}

function roleNote(role: Role): string {
  if (role === 'supervisor') return 'bands and outcomes only';
  if (role === 'engineer') return 'full notes (Governance Engineer)';
  return 'full notes (Educational)';
}

export function buildComplianceDataset(role: Role): ExportDataset {
  const columns = [
    'Instrument', 'Classification', 'Primary source', 'Source URL(s)', 'Source version',
    'Provisions', 'Applicability note', 'Mapping status', 'Policy status',
    'Source reviewed', 'Review due', 'Review owner', 'Mapping rationale'
  ];
  const rows = REGIMES.map((r) => [
    r.name,
    r.kind,
    r.sourceTitle,
    r.sourceUrls.join(' | ') || 'No external source claimed',
    r.sourceVersion,
    r.provisions,
    r.scopeNote,
    r.mappingStatus,
    r.policyStatus,
    r.reviewedAt,
    r.reviewDue,
    r.mappingOwner,
    role === 'supervisor' ? 'Supervisor view: source and applicability fields; legal review remains required.' : r.mappingRationale
  ]);
  return {
    name: 'gien-compliance-2026-355',
    title: `GIEN Compliance Reference - ${REGIMES.length} illustrative entries`,
    columns,
    rows,
    meta: {
      'Data status': 'DEMONSTRATION DATA; no legal applicability or control effectiveness is asserted',
      'Catalog and crosswalk scope': 'This reference inventory is separate from compliance/crosswalk.yaml, which contains only selected control hypotheses. Omission means no mapping is asserted, not that a regime is inapplicable.',
      'Source review date': '2026-12-13',
      'Sealed corpus': SOURCE_DOSSIER + ' (compliance matrix and drills register)',
      'Sealed Merkle root': SOURCE_MERKLE_ROOT,
      'Export role': roleNote(role)
    },
    disclaimer: EXPORT_DISCLAIMER
  };
}

export function buildDrillsDataset(role: Role): ExportDataset {
  const columns = role === 'supervisor'
    ? ['Drill ID', 'Outcome', 'Band']
    : ['Drill', 'Date', 'Mode', 'Outcome', 'Convergence', 'Target', 'Replay determinism', 'Band', 'Note'];
  const rows = DRILLS.map((d) => role === 'supervisor'
    ? [d.id, d.outcome, d.band]
    : [
        `${d.id} ${d.name}`,
        d.date,
        d.mode,
        d.outcome,
        d.convergence || '-',
        d.target,
        d.replayDeterminism,
        d.band,
        d.note
      ]);
  return {
    name: 'gien-drills-2026-355',
    title: 'GIEN Supervisory Digital Twin - Drills Register',
    columns,
    rows,
    meta: {
      'Sealed corpus': SOURCE_DOSSIER + ' (compliance matrix and drills register)',
      'Sealed Merkle root': SOURCE_MERKLE_ROOT,
      'Export role': roleNote(role)
    },
    disclaimer: EXPORT_DISCLAIMER
  };
}

/** CSV field with formula-injection guard (=, +, -, @, tab prefixes get a leading quote). */
function csvField(v: string): string {
  const s = String(v);
  const guarded = /^[=+\-@\t]/.test(s) ? "'" + s : s;
  return /[",\n]/.test(guarded) ? '"' + guarded.replace(/"/g, '""') + '"' : guarded;
}

export function toCsv(ds: ExportDataset): string {
  const lines = [ds.columns.map(csvField).join(',')];
  for (const row of ds.rows) lines.push(row.map(csvField).join(','));
  // WP-176: provenance and the disclaimer travel with the CSV too, so a CSV
  // fragment extracted from the file still carries its simulated-data label.
  lines.push('');
  Object.keys(ds.meta).forEach((k) => {
    lines.push([csvField(k), csvField(ds.meta[k])].join(','));
  });
  lines.push([csvField('Disclaimer'), csvField(ds.disclaimer)].join(','));
  return lines.join('\r\n') + '\r\n';
}

export function toJson(ds: ExportDataset): string {
  const records = ds.rows.map((row) => {
    const o: Record<string, string> = {};
    ds.columns.forEach((c, i) => {
      o[c] = row[i];
    });
    return o;
  });
  return (
    JSON.stringify(
      {
        export: ds.name,
        title: ds.title,
        meta: ds.meta,
        columns: ds.columns,
        records,
        disclaimer: ds.disclaimer
      },
      null,
      2
    ) + '\n'
  );
}

export function downloadBlob(filename: string, mime: string, content: string): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

/**
 * Regulator-style PDF via lazy-loaded jsPDF: banner, metadata, wrapped table,
 * disclaimer, plus a light diagonal per-page watermark (WP-176) so a single
 * page torn out of the document can never pass as evidence on its own.
 */
export async function downloadPdf(ds: ExportDataset): Promise<void> {
  const { jsPDF } = await import('jspdf');
  const doc = new jsPDF({ unit: 'pt', format: 'a4' });
  const pw = doc.internal.pageSize.getWidth();
  const ph = doc.internal.pageSize.getHeight();
  const margin = 40;
  const usable = pw - 2 * margin;
  let y = margin;

  const ensure = (h: number) => {
    if (y + h > ph - margin) {
      doc.addPage();
      y = margin;
    }
  };

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.text('DEMONSTRATION DATA // NOT A REGULATORY FILING', pw / 2, y, { align: 'center' });
  y += 20;
  doc.setFontSize(14);
  doc.text(ds.title, margin, y, { maxWidth: usable });
  y += 20;

  doc.setFont('courier', 'normal');
  doc.setFontSize(9);
  Object.keys(ds.meta).forEach((k) => {
    ensure(12);
    doc.text(k + ': ' + ds.meta[k], margin, y, { maxWidth: usable });
    y += 12;
  });
  y += 6;

  const weights = ds.columns.map((c, i) =>
    Math.max(c.length, ...ds.rows.map((r) => (r[i] || '').length), 8)
  );
  const capped = weights.map((w) => Math.min(w, 60));
  const total = capped.reduce((a, b) => a + b, 0);
  const widths = capped.map((w) => (w / total) * usable);

  const drawRow = (cells: string[], bold: boolean) => {
    doc.setFont('courier', bold ? 'bold' : 'normal');
    doc.setFontSize(8);
    const wrapped = cells.map((c, i) => doc.splitTextToSize(c || '', widths[i] - 4)) as string[][];
    const lineCount = Math.max(...wrapped.map((w) => w.length));
    const rowH = lineCount * 10 + 6;
    ensure(rowH);
    let x = margin;
    wrapped.forEach((lines, i) => {
      lines.forEach((ln, j) => doc.text(ln, x, y + j * 10));
      x += widths[i];
    });
    y += rowH;
    doc.setDrawColor(200);
    doc.line(margin, y - 3, pw - margin, y - 3);
  };

  drawRow(ds.columns, true);
  for (const row of ds.rows) drawRow(row, false);

  y += 10;
  doc.setFont('helvetica', 'italic');
  doc.setFontSize(8);
  const disc = doc.splitTextToSize(ds.disclaimer, usable) as string[];
  disc.forEach((ln) => {
    ensure(11);
    doc.text(ln, margin, y);
    y += 11;
  });

  // WP-176: per-page diagonal watermark, drawn last so it sits under nothing.
  const pages = doc.getNumberOfPages();
  for (let p = 1; p <= pages; p++) {
    doc.setPage(p);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(36);
    doc.setTextColor(215);
    doc.text(PDF_WATERMARK, pw / 2, ph / 2 + 80, { angle: 45, align: 'center' });
  }

  doc.save(ds.name + '.pdf');
}
