import { useMemo, useState } from 'react';
import { Page, Card, ComplianceProgressBar, download, toCsv } from '../components/ui';
import { frameworks } from '../data';
import type { Framework } from '../types';
import { SIMULATED_PROVENANCE } from '../lib/provenance.mjs';
import { createSimulatedArtifact } from '../lib/simulatedArtifact.mjs';

const sgr031 = {
  id: 'SGR-031',
  title: 'Treaty SGR-031 — pre-assembly exhibit set',
  preAssemblyPct: 90,
  exhibitsInCirculation: 12,
  exhibitsTotal: 12,
  assemblyDate: '2026-11-06',
  oscalRev: 1161,
  baseline: 'GIEN-DOSSIER-2026-300',
};

const sgr031Export = createSimulatedArtifact({
  artifactType: 'GIEN_SGR031_PREASSEMBLY_FIXTURE',
  lifecycleStatus: 'PROPOSED',
  provenance: SIMULATED_PROVENANCE,
  record: sgr031,
});

export default function ComplianceMatrix() {
  const [filter, setFilter] = useState<'all' | Framework['family']>('all');
  const [statusFilter, setStatusFilter] = useState<'all' | Framework['status']>('all');

  const filtered = useMemo(() => frameworks.filter(f =>
    (filter === 'all' || f.family === filter) &&
    (statusFilter === 'all' || f.status === statusFilter)
  ), [filter, statusFilter]);

  const exportMatrix = () => {
    download('compliance-matrix.csv', toCsv(filtered.map(f => ({
      id: f.id, name: f.name, status: f.status,
      controls: f.controls, total: f.total,
      oscalSsp: f.oscalSsp, oscalAr: f.oscalAr,
      opaViolations: f.opaViolations, opaWarnings: f.opaWarnings, provenance: f.provenance.status,
    }))), 'text/csv');
  };

  const exportSgr = () => {
    download('sgr031-simulated-fixture.json', JSON.stringify(sgr031Export, null, 2), 'application/json');
  };

  return (
    <Page title="Compliance Matrix" subtitle={filtered.length + ' of ' + frameworks.length + ' frameworks — 18 total'}>
      <Card>
        <div className="flex flex-wrap gap-2 mb-4">
          <div className="flex flex-wrap gap-1">
            {(['all', 'ai', 'financial', 'operational', 'privacy', 'fictional'] as const).map(f => (
              <button key={f} onClick={() => setFilter(f)} className={'text-xs px-2 py-1 rounded border ' + (filter === f ? 'bg-sky-600 text-white border-sky-600' : 'border-slate-300 dark:border-slate-700')}>
                {f === 'all' ? 'All families' : f}
              </button>
            ))}
          </div>
          <div className="flex flex-wrap gap-1 ml-auto">
            {(['all', 'SIMULATED', 'COMPLIANT', 'PARTIAL', 'NON-COMPLIANT', 'PENDING'] as const).map(s => (
              <button key={s} onClick={() => setStatusFilter(s)} className={'text-xs px-2 py-1 rounded border ' + (statusFilter === s ? 'bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900' : 'border-slate-300 dark:border-slate-700')}>
                {s === 'all' ? 'All statuses' : s}
              </button>
            ))}
          </div>
          <button onClick={exportMatrix} className="text-xs px-2 py-1 rounded bg-emerald-600 text-white ml-auto">Export CSV</button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left border-b border-slate-200 dark:border-slate-800">
                <th className="py-2 pr-3">Framework</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2 pr-3">Fixture coverage</th>
                <th className="py-2 pr-3">Fixture OSCAL flags</th>
                <th className="py-2 pr-3">Fixture OPA values</th>
                <th className="py-2 pr-3">Fixture baseline date</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map(f => (
                <tr key={f.id} className="border-b border-slate-100 dark:border-slate-900">
                  <td className="py-2 pr-3">
                    <div className="font-medium">{f.name}</div>
                    <div className="text-xs text-slate-500">{f.family}</div>
                  </td>
                  <td className="py-2 pr-3">
                    <span className={'text-xs px-2 py-0.5 rounded ' + (f.status === 'SIMULATED' ? 'bg-slate-100 text-slate-800 dark:bg-slate-800 dark:text-slate-200' : f.status === 'COMPLIANT' ? 'bg-emerald-100 text-emerald-800' : f.status === 'PARTIAL' ? 'bg-amber-100 text-amber-800' : 'bg-red-100 text-red-800')}>
                      {f.status}
                    </span>
                  </td>
                  <td className="py-2 pr-3 min-w-[140px]"><ComplianceProgressBar value={f.controls} total={f.total} /></td>
                  <td className="py-2 pr-3 text-xs font-mono">{f.oscalSsp ? '✓' : '✗'}/{f.oscalAr ? '✓' : '✗'}</td>
                  <td className="py-2 pr-3 text-xs font-mono">{f.opaViolations}v / {f.opaWarnings}w</td>
                  <td className="py-2 pr-3 text-xs text-slate-500">{f.lastAssessed}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
      <Card title="SIMULATED treaty pre-assembly fixture — SGR-031" action={
        <button onClick={exportSgr} className="text-xs px-2 py-1 rounded bg-emerald-600 text-white">Export simulation JSON</button>
      }>
        <div className="rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 p-3 text-xs text-slate-700 dark:text-slate-300">
          <strong>SIMULATED FIXTURE — PROPOSED LIFECYCLE.</strong> The percentages, exhibit counts, circulation labels, and dates below are illustrative data. They do not establish actual exhibit custody, supervisory circulation, OSCAL validation, or treaty status.
        </div>
        <div className="grid md:grid-cols-2 gap-4 items-start">
          <div>
            <p className="text-sm mb-2">{sgr031.title} — OSCAL catalog rev {sgr031.oscalRev} · baseline of record {sgr031.baseline}.</p>
            <ComplianceProgressBar value={sgr031.preAssemblyPct} total={100} />
            <p className="text-xs text-slate-500 mt-1">Pre-assembly {sgr031.preAssemblyPct}% · {sgr031.exhibitsInCirculation}/{sgr031.exhibitsTotal} exhibit drafts in supervisory college circulation · assembly target {sgr031.assemblyDate}.</p>
          </div>
          <div>
            <div className="flex flex-wrap gap-1">
              {Array.from({ length: sgr031.exhibitsTotal }, (_, i) => (
                <span key={i} className="text-xs px-2 py-0.5 rounded bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300">
                  Draft {String(i + 1).padStart(2, '0')}
                </span>
              ))}
            </div>
            <p className="text-xs text-slate-500 mt-2">The fixture displays {sgr031.exhibitsInCirculation}/{sgr031.exhibitsTotal} sample drafts with a circulation label. This is not evidence of actual supervisory circulation or custody; the date is a historical fixture field.</p>
          </div>
        </div>
      </Card>
    </Page>
  );
}
