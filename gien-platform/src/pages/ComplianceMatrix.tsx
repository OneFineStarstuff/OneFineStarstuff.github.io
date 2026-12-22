import { useMemo, useState } from 'react';
import { Page, Card, ComplianceProgressBar, download, toCsv } from '../components/ui';
import { frameworks } from '../data';
import type { Framework } from '../types';

const complianceNotice = 'Synthetic demonstration data only. These rows are unassessed references, not deployment-specific control tests, legal applicability decisions, OSCAL validation, certification, or regulator acceptance.';

const sgr031 = {
  id: 'SGR-031',
  title: 'Treaty SGR-031 — pre-assembly exhibit set',
  preAssemblyPct: 90,
  exhibitsInCirculation: 12,
  exhibitsTotal: 12,
  assemblyDate: '2026-11-06',
  oscalRev: 1161,
  baseline: 'GIEN-DOSSIER-2026-300',
  disclaimer: 'Fictional scenario fixture only. This export is not evidence of real exhibit circulation, supervisory review, or regulatory filing.',
};

type FamilyFilter = 'all' | Framework['family'];

/** Renders the selectable framework-family filters for the reference table. */
function FamilyFilters({ filter, onFilterChange }: { filter: FamilyFilter; onFilterChange: (value: FamilyFilter) => void }) {
  const families = ['all', 'ai', 'financial', 'operational', 'privacy', 'fictional'] as const;

  return (
    <div className="flex flex-wrap gap-1">
      {families.map(family => (
        <button
          key={family}
          aria-pressed={filter === family}
          onClick={() => onFilterChange(family)}
          className={`text-xs px-2 py-1 rounded border ${filter === family ? 'bg-sky-600 text-white border-sky-600' : 'border-slate-300 dark:border-slate-700'}`}
        >
          {family === 'all' ? 'All families' : family}
        </button>
      ))}
    </div>
  );
}

/** Renders one clearly labeled, unassessed framework reference. */
function FrameworkRow({ framework }: { framework: Framework }) {
  return (
    <tr className="border-b border-slate-100 dark:border-slate-900">
      <td className="py-2 pr-3">
        <div className="font-medium">{framework.name}</div>
        <div className="text-xs text-slate-500">{framework.family}</div>
      </td>
      <td className="py-2 pr-3">
        <span className="text-xs px-2 py-0.5 rounded bg-slate-100 text-slate-800 dark:bg-slate-800 dark:text-slate-200">
          Unassessed · demo
        </span>
      </td>
      <td className="py-2 pr-3 text-xs">{framework.illustrativeMappings}/{framework.illustrativeMappingTotal} example mappings</td>
      <td className="py-2 pr-3 text-xs">SSP {framework.sampleSspPresent ? 'sample present' : 'not included'} · AR {framework.sampleAssessmentResultsPresent ? 'sample present' : 'not included'}</td>
      <td className="py-2 pr-3 text-xs">{framework.demoOpaViolations} demo violations · {framework.demoOpaWarnings} demo warnings</td>
      <td className="py-2 pr-3 text-xs text-slate-500">{framework.fixtureDate}</td>
    </tr>
  );
}

/** Displays the supplied framework references in an accessible table. */
function FrameworkTable({ frameworks: rows }: { frameworks: Framework[] }) {
  return (
      <table className="block w-full overflow-x-auto text-sm">
        <caption className="sr-only">Synthetic, unassessed framework references and illustrative fixture fields</caption>
        <thead>
          <tr className="text-left border-b border-slate-200 dark:border-slate-800">
            <th scope="col" className="py-2 pr-3">Framework</th>
            <th scope="col" className="py-2 pr-3">Assessment status</th>
            <th scope="col" className="py-2 pr-3">Illustrative mappings</th>
            <th scope="col" className="py-2 pr-3">Sample artifacts</th>
            <th scope="col" className="py-2 pr-3">OPA fixture</th>
            <th scope="col" className="py-2 pr-3">Fixture date</th>
          </tr>
        </thead>
        <tbody>
          {rows.map(framework => <FrameworkRow key={framework.id} framework={framework} />)}
        </tbody>
      </table>
  );
}

/** Presents the fictional SGR-031 exhibit fixture and its JSON export action. */
function TreatyPreAssemblyCard({ onExport }: { onExport: () => void }) {
  return (
    <Card title="Treaty pre-assembly — SGR-031" action={
      <button onClick={onExport} className="text-xs px-2 py-1 rounded bg-emerald-600 text-white">Export pre-assembly JSON</button>
    }>
      <div className="grid md:grid-cols-2 gap-4 items-start">
        <div>
          <p className="text-sm mb-2">{sgr031.title} — OSCAL catalog rev {sgr031.oscalRev} · baseline of record {sgr031.baseline}.</p>
          <ComplianceProgressBar value={sgr031.preAssemblyPct} total={100} />
          <p className="text-xs text-slate-500 mt-1">Scenario fixture only: pre-assembly {sgr031.preAssemblyPct}% · {sgr031.exhibitsInCirculation}/{sgr031.exhibitsTotal} sample exhibit drafts · scenario date {sgr031.assemblyDate}. This is not evidence of real circulation, supervisory review, or filing.</p>
        </div>
        <div>
          {Array.from({ length: sgr031.exhibitsTotal }, (_, i) => (
            <span key={i} className="mr-1 inline-block text-xs px-2 py-0.5 rounded bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300">
              Draft {String(i + 1).padStart(2, '0')}
            </span>
          ))}
          <p className="mt-2 text-xs text-slate-500">The 12 labels are illustrative draft placeholders only; no supervisory-college circulation or regulator submission is asserted.</p>
        </div>
      </div>
    </Card>
  );
}

export default function ComplianceMatrix() {
  const [filter, setFilter] = useState<'all' | Framework['family']>('all');
  const filtered = useMemo(() => frameworks.filter(f =>
    filter === 'all' || f.family === filter
  ), [filter]);

  const exportMatrix = () => {
    download('compliance-reference-demo.csv', toCsv(filtered.map(f => ({
      id: f.id,
      name: f.name,
      assessmentStatus: f.status,
      dataClassification: 'synthetic demonstration fixture',
      illustrativeMappings: f.illustrativeMappings,
      illustrativeMappingTotal: f.illustrativeMappingTotal,
      sampleSspPresent: f.sampleSspPresent,
      sampleAssessmentResultsPresent: f.sampleAssessmentResultsPresent,
      demoOpaViolations: f.demoOpaViolations,
      demoOpaWarnings: f.demoOpaWarnings,
      fixtureDate: f.fixtureDate,
      assessmentNotice: complianceNotice,
    }))), 'text/csv');
  };

  const exportSgr = () => {
    download('sgr031-pre-assembly-simulation.json', JSON.stringify(sgr031, null, 2), 'application/json');
  };

  const subtitle = `${filtered.length} of ${frameworks.length} illustrative framework references · ${frameworks.filter(f => f.status !== 'UNASSESSED').length} deployment-specific assessments`;

  return (
    <Page title="Compliance Reference" subtitle={subtitle}>
      <p role="note" className="rounded border border-amber-300 bg-amber-50 p-3 text-sm text-amber-950 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-100">{complianceNotice}</p>
      <Card>
        <div className="flex flex-wrap gap-2 mb-4">
          <FamilyFilters filter={filter} onFilterChange={setFilter} />
          <button onClick={exportMatrix} className="text-xs px-2 py-1 rounded bg-emerald-600 text-white ml-auto">Export CSV</button>
        </div>
        <FrameworkTable frameworks={filtered} />
      </Card>
      <TreatyPreAssemblyCard onExport={exportSgr} />
    </Page>
  );
}
