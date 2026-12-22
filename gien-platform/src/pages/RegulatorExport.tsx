import { useMemo, useState } from 'react';
import { Page, Card, download } from '../components/ui';
import { useToast } from '../contexts';
import { riskIndices, frameworks, domains } from '../data';
import type { Role, Layer } from '../types';

type Classification = 'UNCLASSIFIED' | 'RESTRICTED' | 'CONFIDENTIAL' | 'TREATY-GRADE';

interface Section { title: string; abstract: string; content: string; }

function buildSections(opts: {
  audience: Role; layer: Layer; classification: Classification;
  includeTelemetry: boolean; includeCompliance: boolean; includeDomains: boolean;
  frameworksFilter: 'all' | 'ai' | 'financial' | 'operational' | 'privacy' | 'fictional';
}): Section[] {
  const sections: Section[] = [];
  if (opts.includeTelemetry) {
    sections.push({
      title: `Systemic Risk Telemetry — S_sys / G-SRI / C-SRI — 2026-10-26 — ${opts.classification}`,
      abstract: 'Composite indices show a slight easing across all headline measures. Narrative p(doom) fields remain simulation-only.',
      content: riskIndices.map(r =>
        `${r.label} = ${r.value.toFixed(3)} (Δ ${r.delta >= 0 ? '+' : ''}${r.delta.toFixed(3)})${r.fictional ? '  [SIMULATION FIELD]' : ''}`
      ).join('\n'),
    });
  }
  if (opts.includeCompliance) {
    const filtered = opts.frameworksFilter === 'all' ? frameworks : frameworks.filter(f => f.family === opts.frameworksFilter);
    sections.push({
      title: `Cross-Jurisdictional Compliance Matrix — ${filtered.length} Frameworks — 2026-10-26 — ${opts.classification}`,
      abstract: `0 of ${filtered.length} references have a deployment-specific assessment. These synthetic fixtures make no legal-applicability, compliance, certification, or regulator-acceptance determination.`,
      content: filtered.map(f =>
        `${f.name}\n  Assessment status: UNASSESSED (demo fixture)\n  Illustrative mappings: ${f.illustrativeMappings}/${f.illustrativeMappingTotal} (not tested controls)\n  Sample artifacts: SSP ${f.sampleSspPresent ? 'present' : 'not included'} · assessment results ${f.sampleAssessmentResultsPresent ? 'present' : 'not included'} (presence is not OSCAL validation)\n  OPA fixture counters: ${f.demoOpaViolations} demo violations / ${f.demoOpaWarnings} demo warnings (not a live policy evaluation)\n  Fixture date: ${f.fixtureDate} (not an assessment date)`
      ).join('\n\n'),
    });
  }
  if (opts.includeDomains) {
    sections.push({
      title: `GIEN Control Domains 01–10 — 2026-10-26 — ${opts.classification}`,
      abstract: 'The synthetic fixture lists nine GREEN domains and one AMBER domain. These are scenario values, not measured operational posture or an active waiver.',
      content: domains.map(d => `Domain ${d.id} — ${d.name}: ${d.status} (risk ${d.risk.toFixed(2)}, ${d.openRemediations} open remediations)`).join('\n'),
    });
  }
  return sections;
}

type FrameworkFilter = 'all' | 'ai' | 'financial' | 'operational' | 'privacy' | 'fictional';

interface ExportConfigurationProps {
  audience: Role;
  setAudience: (value: Role) => void;
  layer: Layer;
  setLayer: (value: Layer) => void;
  classification: Classification;
  setClassification: (value: Classification) => void;
  includeTelemetry: boolean;
  setIncludeTelemetry: (value: boolean) => void;
  includeCompliance: boolean;
  setIncludeCompliance: (value: boolean) => void;
  includeDomains: boolean;
  setIncludeDomains: (value: boolean) => void;
  frameworksFilter: FrameworkFilter;
  setFrameworksFilter: (value: FrameworkFilter) => void;
  downloadMd: () => void;
  printPdf: () => void;
}

/** Collects the presentation and fixture-selection options for a dossier export. */
function ExportConfiguration(props: ExportConfigurationProps) {
  return (
    <Card title="Configuration">
        <label className="mb-3 block text-sm">
          <span className="text-slate-500">Audience</span>
          <select value={props.audience} onChange={e => props.setAudience(e.target.value as Role)} className="mt-1 w-full border rounded px-2 py-1 bg-white dark:bg-slate-800 border-slate-300 dark:border-slate-700">
            <option value="regulator">Regulator</option>
            <option value="executive">Executive</option>
            <option value="college">Supervisory College</option>
            <option value="educational">Educational</option>
          </select>
        </label>
        <label className="mb-3 block text-sm">
          <span className="text-slate-500">Layer</span>
          <select value={props.layer} onChange={e => props.setLayer(e.target.value as Layer)} className="mt-1 w-full border rounded px-2 py-1 bg-white dark:bg-slate-800 border-slate-300 dark:border-slate-700">
            <option value="executive">Executive</option>
            <option value="engineering">Engineering</option>
            <option value="crypto">Cryptographic</option>
          </select>
        </label>
        <label className="mb-3 block text-sm">
          <span className="text-slate-500">Classification</span>
          <select value={props.classification} onChange={e => props.setClassification(e.target.value as Classification)} className="mt-1 w-full border rounded px-2 py-1 bg-white dark:bg-slate-800 border-slate-300 dark:border-slate-700">
            <option>UNCLASSIFIED</option>
            <option>RESTRICTED</option>
            <option>CONFIDENTIAL</option>
            <option>TREATY-GRADE</option>
          </select>
        </label>
        <div className="mb-3 space-y-1">
          <label className="flex items-center gap-2"><input type="checkbox" checked={props.includeTelemetry} onChange={e => props.setIncludeTelemetry(e.target.checked)} /> Include systemic risk telemetry</label>
          <label className="flex items-center gap-2"><input type="checkbox" checked={props.includeCompliance} onChange={e => props.setIncludeCompliance(e.target.checked)} /> Include compliance matrix</label>
          <label className="flex items-center gap-2"><input type="checkbox" checked={props.includeDomains} onChange={e => props.setIncludeDomains(e.target.checked)} /> Include control domains</label>
        </div>
        <label className="mb-3 block text-sm">
          <span className="text-slate-500">Framework filter</span>
          <select value={props.frameworksFilter} onChange={e => props.setFrameworksFilter(e.target.value as FrameworkFilter)} className="mt-1 w-full border rounded px-2 py-1 bg-white dark:bg-slate-800 border-slate-300 dark:border-slate-700">
            <option value="all">All families</option>
            <option value="ai">AI governance</option>
            <option value="financial">Financial</option>
            <option value="operational">Operational</option>
            <option value="privacy">Privacy</option>
            <option value="fictional">Fictional / Treaty</option>
          </select>
        </label>
        <div className="flex gap-2 pt-2">
          <button onClick={props.downloadMd} className="px-3 py-1.5 text-sm rounded bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900">Download Markdown</button>
          <button onClick={props.printPdf} className="px-3 py-1.5 text-sm rounded bg-sky-600 text-white">Print / PDF</button>
        </div>
    </Card>
  );
}

function ExportPreview({ sections, document }: { sections: Section[]; document: string }) {
  return (
    <Card title="Preview">
      <pre className="text-xs font-mono whitespace-pre-wrap max-h-[60vh] overflow-y-auto bg-slate-50 dark:bg-slate-900 p-3 rounded">
        {sections.length === 0 ? 'Select at least one section to include.' : document}
      </pre>
    </Card>
  );
}

export default function RegulatorExport() {
  const { push } = useToast();
  const [audience, setAudience] = useState<Role>('regulator');
  const [layer, setLayer] = useState<Layer>('executive');
  const [classification, setClassification] = useState<Classification>('CONFIDENTIAL');
  const [includeTelemetry, setIncludeTelemetry] = useState(true);
  const [includeCompliance, setIncludeCompliance] = useState(true);
  const [includeDomains, setIncludeDomains] = useState(true);
  const [frameworksFilter, setFrameworksFilter] = useState<'all' | 'ai' | 'financial' | 'operational' | 'privacy' | 'fictional'>('all');

  const sections = useMemo(() => buildSections({ audience, layer, classification, includeTelemetry, includeCompliance, includeDomains, frameworksFilter }), [audience, layer, classification, includeTelemetry, includeCompliance, includeDomains, frameworksFilter]);

  const doc = sections.map(s => `<title>${s.title}</title>\n<abstract>${s.abstract}</abstract>\n<content>\n${s.content}\n</content>`).join('\n\n---\n\n');

  const downloadMd = () => {
    const header = `# GIEN Simulation Dossier — FICTIONAL / SYNTHETIC DATA\n\nThis is a demonstration export, not a regulatory filing, compliance determination, control assessment, OSCAL validation, certification, or regulator acceptance.\n\nClassification: ${classification}\nAudience: ${audience}\nLayer: ${layer}\nScenario window: 2026-10-26T09:00:00Z\n\n---\n\n`;
    download('gien-dossier-2026-10-26.md', header + doc, 'text/markdown');
    push({ severity: 'GREEN', title: 'Dossier exported', body: 'Markdown downloaded with fictional watermark intact.' });
  };

  const printPdf = () => {
    const w = globalThis.open('', '_blank');
    if (!w) return;
    w.document.write(`<html><head><title>GIEN Dossier</title>
      <style>body{font-family:ui-sans-serif,sans-serif;padding:32px;max-width:900px;margin:auto;line-height:1.6}
      .wm{background:#fff7e6;border:1px solid #f59e0b;color:#92400e;padding:6px 10px;font-size:11px;font-family:monospace;margin-bottom:16px}
      pre{white-space:pre-wrap;font-family:ui-monospace,monospace;font-size:12px;background:#f8fafc;padding:8px;border-radius:4px}
      h2{font-size:16px;margin-top:24px}</style></head>
      <body>
      <div class="wm">FICTIONAL / SYNTHETIC DATA — NOT A REGULATORY FILING OR COMPLIANCE DETERMINATION</div>
      <h1>GIEN Dossier — ${classification}</h1>
      <p>Audience: ${audience} · Layer: ${layer} · Window: 2026-10-26T09:00:00Z</p>
      ${sections.map(s => `<h2>${s.title}</h2><p><em>${s.abstract}</em></p><pre>${s.content.replace(/</g, '&lt;')}</pre>`).join('')}
      </body></html>`);
    w.document.close();
    w.focus();
    w.print();
  };

  return (
    <Page title="Simulation Dossier Export" subtitle="Build a clearly labeled synthetic scenario dossier for download or print">
      <div className="grid md:grid-cols-2 gap-4">
        <ExportConfiguration
          audience={audience}
          setAudience={setAudience}
          layer={layer}
          setLayer={setLayer}
          classification={classification}
          setClassification={setClassification}
          includeTelemetry={includeTelemetry}
          setIncludeTelemetry={setIncludeTelemetry}
          includeCompliance={includeCompliance}
          setIncludeCompliance={setIncludeCompliance}
          includeDomains={includeDomains}
          setIncludeDomains={setIncludeDomains}
          frameworksFilter={frameworksFilter}
          setFrameworksFilter={setFrameworksFilter}
          downloadMd={downloadMd}
          printPdf={printPdf}
        />
        <ExportPreview sections={sections} document={doc} />
      </div>
    </Page>
  );
}
