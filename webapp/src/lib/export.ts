/**
 * M4 (WP-110): demonstration export utilities for the GIEN supervisory console.
 * CSV and JSON are produced natively; PDF uses jsPDF, lazy-loaded so the core
 * bundle keeps working without it.
 *
 * Exports are demonstration renderings, not regulatory filings or evidence of
 * control operation. Keep the simulation disclaimer attached to every format.
 *
 * Role-gating: supervisor drill exports carry bands and outcomes only; engineer
 * and educational exports add the demonstration notes.
 */
import { REGIMES } from '../data/regimes';
import { DRILLS } from '../data/drills';
import { Role } from '../types/gien';

export const EXPORT_DISCLAIMER =
  'DEMONSTRATION DATA. GIEN, Omni-Sentinel, all indices, drills, filings, signatures and ' +
  'cryptographic references are simulated. This export is not legal advice, evidence of control ' +
  'operation, a compliance determination, a certification or a regulator filing/acceptance.';

export interface ExportDataset {
  /** File stem without extension, e.g. gien-compliance-2026-320. */
  name: string;
  title: string;
  columns: string[];
  rows: string[][];
  meta: Record<string, string>;
  disclaimer: string;
}

/** Describe which demonstration details the export includes for the selected role. */
function roleNote(role: Role): string {
  if (role === 'supervisor') return 'bands and outcomes only';
  if (role === 'engineer') return 'full notes (Governance Engineer)';
  return 'full notes (Educational)';
}

/** Build the role-scoped demonstration compliance reference dataset. */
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
    role === 'supervisor' ? 'Supervisor view: use source and applicability fields; legal review remains required.' : r.mappingRationale
  ]);
  return {
    name: 'gien-compliance-reference-2026-12-13',
    title: `GIEN Compliance Reference - ${REGIMES.length} illustrative entries`,
    columns,
    rows,
    meta: {
      'Data status': 'DEMONSTRATION DATA; no legal applicability or control effectiveness is asserted',
      'Source review date': '2026-12-13',
      'Export role': roleNote(role)
    },
    disclaimer: EXPORT_DISCLAIMER
  };
}

/** Build the role-scoped demonstration digital-twin drill dataset. */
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
    name: 'gien-drills-2026-320',
    title: 'GIEN Supervisory Digital Twin - Drills Register',
    columns,
    rows,
    meta: {
      'Data status': 'DEMONSTRATION DATA; no verified drill execution is asserted',
      'Dataset reference': 'GIEN drill fixtures (simulation-only)',
      'Export role': roleNote(role)
    },
    disclaimer: EXPORT_DISCLAIMER
  };
}

/** CSV field with formula-injection guard (=, +, -, @, tab prefixes get a leading quote). */
function csvField(field: string): string {
  const value = String(field);
  const guarded = /^[=+\-@\t]/.test(value) ? `'${value}` : value;
  return /[",\n]/.test(guarded) ? `"${guarded.replace(/"/g, '""')}"` : guarded;
}

/** Serialize the dataset to CSV, escaping cells and guarding formula prefixes. */
export function toCsv(ds: ExportDataset): string {
  const lines = [ds.columns.map(csvField).join(',')];
  for (const row of ds.rows) lines.push(row.map(csvField).join(','));
  return `${lines.join('\r\n')}\r\n`;
}

/** Serialize the dataset to its versioned JSON representation. */
export function toJson(ds: ExportDataset): string {
  const records = ds.rows.map((row) => {
    const record: Record<string, string> = {};
    ds.columns.forEach((column, index) => {
      record[column] = row[index];
    });
    return record;
  });
  const json = JSON.stringify(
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
  );
  return `${json}\n`;
}

/** Trigger a browser download for a text export. */
export function downloadBlob(filename: string, mime: string, content: string): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const downloadAnchor = document.createElement('a');
  downloadAnchor.href = url;
  downloadAnchor.download = filename;
  document.body.appendChild(downloadAnchor);
  downloadAnchor.click();
  downloadAnchor.remove();
  URL.revokeObjectURL(url);
}

/** Regulator-style PDF via lazy-loaded jsPDF: banner, metadata, wrapped table, disclaimer. */
export async function downloadPdf(ds: ExportDataset): Promise<void> {
  const { jsPDF } = await import('jspdf');
  const doc = new jsPDF({ unit: 'pt', format: 'a4' });
  const pw = doc.internal.pageSize.getWidth();
  const ph = doc.internal.pageSize.getHeight();
  const margin = 40;
  const usable = pw - 2 * margin;
  let y = margin;

  /** Add a new page whenever the requested content would exceed the margin. */
  const ensure = (requiredHeight: number) => {
    if (y + requiredHeight > ph - margin) {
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
  Object.keys(ds.meta).forEach((metadataKey) => {
    ensure(12);
    doc.text(`${metadataKey}: ${ds.meta[metadataKey]}`, margin, y, { maxWidth: usable });
    y += 12;
  });
  y += 6;

  const weights = ds.columns.map((c, i) =>
    Math.max(c.length, ...ds.rows.map((r) => (r[i] || '').length), 8)
  );
  const capped = weights.map((w) => Math.min(w, 60));
  const total = capped.reduce((a, b) => a + b, 0);
  const widths = capped.map((w) => (w / total) * usable);

  /** Draw a wrapped table row and keep subsequent rows within page bounds. */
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

  doc.save(`${ds.name}.pdf`);
}
