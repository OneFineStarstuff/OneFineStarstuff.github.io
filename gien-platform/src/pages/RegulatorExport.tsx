import { useMemo, useState } from 'react';
import { Page, Card, download } from '../components/ui';
import { useToast } from '../contexts';
import { riskIndices, frameworks, domains } from '../data';
import {
  createInternalSimulationReportMetadata,
  escapeHtml,
} from '../lib/internalReport.mjs';
import type {
  InternalAudienceProfile,
  InternalClassificationLabel,
  InternalPresentationLayer,
} from '../lib/internalReport.mjs';

type Section = { title: string; abstract: string; content: string };

const AUDIENCE_LABELS: Record<InternalAudienceProfile, string> = {
  'g-sifi': 'G-SIFI / LFI internal review',
  engineer: 'Governance engineering',
  executive: 'Executive review',
};

const LAYER_LABELS: Record<InternalPresentationLayer, string> = {
  executive: 'Executive',
  engineering: 'Engineering',
  crypto: 'Cryptographic',
};

function buildSections(opts: {
  classificationLabel: InternalClassificationLabel;
  includeTelemetry: boolean;
  includeCompliance: boolean;
  includeDomains: boolean;
  frameworksFilter: 'all' | 'ai' | 'financial' | 'fictional';
}): Section[] {
  const sections: Section[] = [];
  if (opts.includeTelemetry) {
    sections.push({
      title: `SIMULATED Systemic Risk Fixtures — S_sys / G-SRI / C-SRI — baseline 2026-10-26 — ${opts.classificationLabel}`,
      abstract: 'All index values and trend series are SIMULATED bundled fixtures. They are not observations, forecasts, or verified risk estimates.',
      content: riskIndices.map(r =>
        `${r.label} = ${r.value.toFixed(3)} (Δ ${r.delta >= 0 ? '+' : ''}${r.delta.toFixed(3)}) [SIMULATED FIXTURE]`
      ).join('\n'),
    });
  }
  if (opts.includeCompliance) {
    const filtered = opts.frameworksFilter === 'all' ? frameworks : frameworks.filter(f => f.family === opts.frameworksFilter);
    sections.push({
      title: `SIMULATED Framework Coverage Fixtures — ${filtered.length} Frameworks — baseline 2026-10-26 — ${opts.classificationLabel}`,
      abstract: `All ${filtered.length} framework rows are SIMULATED fixtures. Control counts and OSCAL/OPA fields are illustrative metadata and do not establish conformity or legal compliance.`,
      content: filtered.map(f =>
        `${f.name}\n  Status: ${f.status}\n  Controls: ${f.controls}/${f.total}\n  OSCAL SSP: ${f.oscalSsp} · AR: ${f.oscalAr}\n  OPA: ${f.opaViolations} violations / ${f.opaWarnings} warnings`
      ).join('\n\n'),
    });
  }
  if (opts.includeDomains) {
    sections.push({
      title: `SIMULATED GIEN Control Domain Fixtures 01–10 — baseline 2026-10-26 — ${opts.classificationLabel}`,
      abstract: 'All domain bands, risk values, and remediation counts are simulated fixture data and are not live control status.',
      content: domains.map(d => `Domain ${d.id} — ${d.name}: ${d.status} (risk ${d.risk.toFixed(2)}, ${d.openRemediations} open remediations)`).join('\n'),
    });
  }
  return sections;
}

function buildMarkdownHeader(metadata: ReturnType<typeof createInternalSimulationReportMetadata>) {
  return [
    '# GIEN Internal Simulation Report',
    '',
    '**SIMULATED — NOT LIVE TELEMETRY OR A COMPLIANCE DETERMINATION**',
    '',
    `Audience scope: ${metadata.audienceScope}`,
    `Internal review profile: ${AUDIENCE_LABELS[metadata.audienceProfile]}`,
    `Presentation layer: ${LAYER_LABELS[metadata.presentationLayer]} (descriptive only; does not filter or redact content)`,
    `Document label: ${metadata.classificationLabel} (display only; does not enforce access control, authorization, or redaction)`,
    `Data status: ${metadata.dataStatus}`,
    `Source ID: ${metadata.sourceIds.join(', ')}`,
    `Generated at: ${metadata.generatedAt}`,
    'Reporting / observation window: NOT ASSIGNED — static fixture data has no observation window',
    `Disclaimer: ${metadata.disclaimer}`,
    '',
    '---',
    '',
  ].join('\n');
}

export default function RegulatorExport() {
  const { push } = useToast();
  const [audienceProfile, setAudienceProfile] = useState<InternalAudienceProfile>('executive');
  const [presentationLayer, setPresentationLayer] = useState<InternalPresentationLayer>('executive');
  const [classificationLabel, setClassificationLabel] = useState<InternalClassificationLabel>('INTERNAL-REVIEW');
  const [includeTelemetry, setIncludeTelemetry] = useState(true);
  const [includeCompliance, setIncludeCompliance] = useState(true);
  const [includeDomains, setIncludeDomains] = useState(true);
  const [frameworksFilter, setFrameworksFilter] = useState<'all' | 'ai' | 'financial' | 'fictional'>('all');

  const sections = useMemo(() => buildSections({
    classificationLabel,
    includeTelemetry,
    includeCompliance,
    includeDomains,
    frameworksFilter,
  }), [classificationLabel, includeTelemetry, includeCompliance, includeDomains, frameworksFilter]);

  const doc = sections.map(s => `<title>${s.title}</title>\n<abstract>${s.abstract}</abstract>\n<content>\n${s.content}\n</content>`).join('\n\n---\n\n');

  const createMetadata = () => createInternalSimulationReportMetadata({
    generatedAt: new Date().toISOString(),
    audienceProfile,
    presentationLayer,
    classificationLabel,
  });

  const downloadMd = () => {
    const metadata = createMetadata();
    download('gien-internal-simulation-report.md', buildMarkdownHeader(metadata) + doc, 'text/markdown');
    push({ severity: 'GREEN', title: 'Internal simulation report exported', body: 'Markdown report generated with SIMULATED provenance and no observation window.' });
  };

  const printPdf = () => {
    const metadata = createMetadata();
    const w = globalThis.open('', '_blank');
    if (!w) return;
    w.opener = null;
    w.document.write(`<html><head><title>GIEN Internal Simulation Report</title>
      <style>body{font-family:ui-sans-serif,sans-serif;padding:32px;max-width:900px;margin:auto;line-height:1.6}
      .wm{background:#fff7e6;border:1px solid #f59e0b;color:#92400e;padding:6px 10px;font-size:11px;font-family:monospace;margin-bottom:16px}
      pre{white-space:pre-wrap;font-family:ui-monospace,monospace;font-size:12px;background:#f8fafc;padding:8px;border-radius:4px}
      h2{font-size:16px;margin-top:24px}</style></head>
      <body>
      <div class="wm">SIMULATED — INTERNAL ONLY — NOT A REGULATORY SUBMISSION</div>
      <h1>GIEN Internal Simulation Report</h1>
      <p>Audience scope: ${escapeHtml(metadata.audienceScope)} · Internal review profile: ${escapeHtml(AUDIENCE_LABELS[metadata.audienceProfile])}</p>
      <p>Presentation layer: ${escapeHtml(LAYER_LABELS[metadata.presentationLayer])} (descriptive only; does not filter or redact content)</p>
      <p>Document label: ${escapeHtml(metadata.classificationLabel)} (display only; not access control, authorization, or redaction)</p>
      <p>Data status: ${escapeHtml(metadata.dataStatus)} · Source ID: ${escapeHtml(metadata.sourceIds.join(', '))}</p>
      <p>Generated at: ${escapeHtml(metadata.generatedAt)}</p>
      <p>Reporting / observation window: NOT ASSIGNED — static fixture data has no observation window.</p>
      <p><em>${escapeHtml(metadata.disclaimer)}</em></p>
      ${sections.map(s => `<h2>${escapeHtml(s.title)}</h2><p><em>${escapeHtml(s.abstract)}</em></p><pre>${escapeHtml(s.content)}</pre>`).join('')}
      </body></html>`);
    w.document.close();
    w.focus();
    w.print();
  };

  return (
    <Page title="Internal Simulation Export" subtitle="Generate internal-only fixture documents; no external circulation or regulatory submission">
      <div className="rounded-md border border-amber-300 bg-amber-50 px-3 py-2 text-xs leading-relaxed text-amber-950 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-200 mb-4">
        <strong>SIMULATED / INTERNAL ONLY.</strong> Audience profile, presentation layer, and document label are descriptive metadata only. They do not provide authorization, access control, confidentiality, or redaction. Exported reports contain static fixtures and are not regulatory submissions.
      </div>
      <div className="grid md:grid-cols-2 gap-4">
        <Card title="Configuration">
          <div className="space-y-3 text-sm">
            <label className="block">
              <span className="text-slate-500">Internal review profile</span>
              <select value={audienceProfile} onChange={e => setAudienceProfile(e.target.value as InternalAudienceProfile)} className="mt-1 w-full border rounded px-2 py-1 bg-white dark:bg-slate-800 border-slate-300 dark:border-slate-700">
                <option value="executive">Executive review</option>
                <option value="engineer">Governance engineering</option>
                <option value="g-sifi">G-SIFI / LFI internal review</option>
              </select>
            </label>
            <label className="block">
              <span className="text-slate-500">Presentation layer (descriptive only)</span>
              <select value={presentationLayer} onChange={e => setPresentationLayer(e.target.value as InternalPresentationLayer)} className="mt-1 w-full border rounded px-2 py-1 bg-white dark:bg-slate-800 border-slate-300 dark:border-slate-700">
                <option value="executive">Executive</option>
                <option value="engineering">Engineering</option>
                <option value="crypto">Cryptographic</option>
              </select>
            </label>
            <label className="block">
              <span className="text-slate-500">Document label (display only)</span>
              <select value={classificationLabel} onChange={e => setClassificationLabel(e.target.value as InternalClassificationLabel)} className="mt-1 w-full border rounded px-2 py-1 bg-white dark:bg-slate-800 border-slate-300 dark:border-slate-700">
                <option value="INTERNAL-REVIEW">INTERNAL-REVIEW</option>
                <option value="INTERNAL-DEMO">INTERNAL-DEMO</option>
                <option value="SYNTHETIC-ONLY">SYNTHETIC-ONLY</option>
              </select>
            </label>
            <div className="space-y-1">
              <label className="flex items-center gap-2"><input type="checkbox" checked={includeTelemetry} onChange={e => setIncludeTelemetry(e.target.checked)} /> Include systemic risk fixtures</label>
              <label className="flex items-center gap-2"><input type="checkbox" checked={includeCompliance} onChange={e => setIncludeCompliance(e.target.checked)} /> Include framework coverage fixtures</label>
              <label className="flex items-center gap-2"><input type="checkbox" checked={includeDomains} onChange={e => setIncludeDomains(e.target.checked)} /> Include control domain fixtures</label>
            </div>
            <label className="block">
              <span className="text-slate-500">Framework filter</span>
              <select value={frameworksFilter} onChange={e => setFrameworksFilter(e.target.value as 'all' | 'ai' | 'financial' | 'fictional')} className="mt-1 w-full border rounded px-2 py-1 bg-white dark:bg-slate-800 border-slate-300 dark:border-slate-700">
                <option value="all">All families</option>
                <option value="ai">AI governance</option>
                <option value="financial">Financial</option>
                <option value="fictional">Fictional / Treaty</option>
              </select>
            </label>
            <div className="flex gap-2 pt-2">
              <button onClick={downloadMd} className="px-3 py-1.5 text-sm rounded bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900">Download Markdown</button>
              <button onClick={printPdf} className="px-3 py-1.5 text-sm rounded bg-sky-600 text-white">Print / PDF</button>
            </div>
          </div>
        </Card>
        <Card title="Preview">
          <div className="text-xs mb-2 text-slate-500">
            Data status: SIMULATED · Audience scope: INTERNAL_ONLY · Generated at: assigned at export time · Reporting window: NOT ASSIGNED
          </div>
          <pre className="text-xs font-mono whitespace-pre-wrap max-h-[60vh] overflow-y-auto bg-slate-50 dark:bg-slate-900 p-3 rounded">
{sections.length === 0 ? 'Select at least one section to include.' : doc}
          </pre>
        </Card>
      </div>
    </Page>
  );
}
