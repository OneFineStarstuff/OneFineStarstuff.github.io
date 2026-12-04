import { Page, Card, StatusBadge } from '../components/ui';
import { monitoringTasks, alertLadder, monitoringGaps } from '../data/monitoring';
import type { MonitorPlane } from '../data/monitoring';

const planeStyle: Record<MonitorPlane, string> = {
  'IN-PROCESS': 'border-sky-300 text-sky-800 dark:border-sky-800 dark:text-sky-300',
  SUPERVISORY: 'border-violet-300 text-violet-800 dark:border-violet-800 dark:text-violet-300',
  'ON-DEMAND': 'border-slate-300 text-slate-600 dark:border-slate-700 dark:text-slate-400',
};

const alertStyle: Record<string, string> = {
  GREEN: 'bg-emerald-100 text-emerald-800 border-emerald-300 dark:bg-emerald-950 dark:text-emerald-300 dark:border-emerald-800',
  'EL-1': 'bg-amber-100 text-amber-800 border-amber-300 dark:bg-amber-950 dark:text-amber-300 dark:border-amber-800',
  ELEVATED: 'bg-orange-100 text-orange-800 border-orange-300 dark:bg-orange-950 dark:text-orange-300 dark:border-orange-800',
  RED: 'bg-red-100 text-red-800 border-red-300 dark:bg-red-950 dark:text-red-300 dark:border-red-800',
};

export default function OmniSentinelDashboard() {
  const cards = [
    { name: 'Cognitive Execution Environment', status: 'GREEN' as const, stat: '4 workers / 0 stuck' },
    { name: 'StaR-MoE Router', status: 'GREEN' as const, stat: 'Entropy 0.93 · smoothing 1.4' },
    { name: 'Guardian Attestation', status: 'GREEN' as const, stat: '100% density · 0 mismatches' },
    { name: 'Infinity Pillar Readiness', status: 'AMBER' as const, stat: 'Level 3 of 5' },
    { name: 'IASOS CivilizationalReadinessMonitor', status: 'GREEN' as const, stat: 'Steady state' },
    { name: 'MaterialChangeTracker (PQC ledger)', status: 'GREEN' as const, stat: '0 unreviewed deltas' },
  ];
  return (
    <Page title="Omni-Sentinel Dashboard" subtitle="Mesh health, MoE routing, Guardian Attestation, Infinity Pillar">
      <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-4">
        {cards.map(c => (
          <Card key={c.name}>
            <div className="flex items-start justify-between gap-2">
              <div>
                <div className="text-sm font-medium">{c.name}</div>
                <div className="text-xs text-slate-500 mt-1">{c.stat}</div>
              </div>
              <StatusBadge status={c.status} />
            </div>
          </Card>
        ))}
      </div>

      <Card
        title="Continuous monitoring loops"
        action={<span className="text-xs text-slate-500">{monitoringTasks.length} configured tasks</span>}
      >
        <p className="text-xs text-slate-500 dark:text-slate-400 mb-3">
          Configured loop inventory, not a live observation. Cadences and sources are read from the
          repository; all telemetry is DEMONSTRATION DATA.
        </p>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[860px] text-sm">
            <thead>
              <tr className="text-left text-xs uppercase tracking-wide text-slate-500 border-b border-slate-200 dark:border-slate-800">
                <th className="py-2 pr-3 font-medium">Task</th>
                <th className="py-2 pr-3 font-medium">Plane</th>
                <th className="py-2 pr-3 font-medium">Cadence</th>
                <th className="py-2 pr-3 font-medium">Telemetry source</th>
                <th className="py-2 font-medium">Escalation / remediation</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {monitoringTasks.map(t => (
                <tr key={t.id} className="align-top">
                  <td className="py-3 pr-3">
                    <div className="font-medium">
                      <span className="font-mono text-xs text-slate-500 mr-2">{t.id}</span>
                      {t.name}
                    </div>
                    <div className="text-xs text-slate-500 mt-1 max-w-xs">{t.purpose}</div>
                  </td>
                  <td className="py-3 pr-3">
                    <span className={`inline-flex px-2 py-0.5 rounded border text-[10px] font-mono ${planeStyle[t.plane]}`}>
                      {t.plane}
                    </span>
                  </td>
                  <td className="py-3 pr-3 text-xs whitespace-nowrap">{t.cadence}</td>
                  <td className="py-3 pr-3 text-xs max-w-xs">{t.source}</td>
                  <td className="py-3 text-xs max-w-xs">{t.escalation}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      <div className="grid lg:grid-cols-2 gap-4">
        <Card title="Alerting ladder">
          <ul className="space-y-3">
            {alertLadder.map(a => (
              <li key={a.level} className="flex items-start gap-3">
                <span className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-mono font-medium border whitespace-nowrap ${alertStyle[a.level]}`}>
                  {a.level}
                </span>
                <div className="text-xs">
                  <div className="text-sm">{a.meaning}</div>
                  <div className="text-slate-500 mt-1">{a.loopBehavior}</div>
                  <div className="text-slate-500 mt-1"><span className="font-medium">Remediation:</span> {a.remediation}</div>
                </div>
              </li>
            ))}
          </ul>
        </Card>
        <Card title="Known gaps">
          <ul className="list-disc pl-5 space-y-2 text-xs text-slate-600 dark:text-slate-400">
            {monitoringGaps.map(g => <li key={g}>{g}</li>)}
          </ul>
        </Card>
      </div>
    </Page>
  );
}
