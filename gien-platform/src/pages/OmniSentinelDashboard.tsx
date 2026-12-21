import { Page, Card, StatusBadge } from '../components/ui';
import { DOSSIER_355 } from '../../../webapp/src/data/dossier-2026-355';

export default function OmniSentinelDashboard() {
  const metrics = DOSSIER_355.indices.slice(0, 6);

  return (
    <Page
      title="Omni-Sentinel Dashboard"
      subtitle={`Shared supervisory snapshot · ${DOSSIER_355.dossierId} · ${DOSSIER_355.window}`}
    >
      <p className="mb-4 rounded border border-amber-300 bg-amber-50 p-3 text-sm text-amber-950 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-100">
        DEMONSTRATION DATA — both supervisory consoles read this immutable dossier fixture; it is not live telemetry or an independent verification.
      </p>
      <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-4">
        {metrics.map((metric) => (
          <Card key={metric.key}>
            <div className="flex items-start justify-between gap-2">
              <div>
                <div className="text-sm font-medium">{metric.label}</div>
                <div className="mt-1 font-mono text-xl">{metric.value}</div>
                <div className="mt-1 text-xs text-slate-500">{metric.note}</div>
              </div>
              <StatusBadge status={metric.band} />
            </div>
          </Card>
        ))}
      </div>
      <Card title="Dossier control domains">
        <div className="grid gap-3 sm:grid-cols-2">
          {DOSSIER_355.domains.map((domain) => (
            <div key={domain.id} className="flex items-start justify-between gap-3 border-b border-slate-200 pb-2 dark:border-slate-700">
              <div>
                <div className="text-sm font-medium">{domain.id} · {domain.name}</div>
                <div className="mt-1 text-xs text-slate-500">{domain.note}</div>
              </div>
              <StatusBadge status={domain.status} />
            </div>
          ))}
        </div>
      </Card>
      <p className="break-all text-xs text-slate-500">Source seal: {DOSSIER_355.merkleRoot}</p>
    </Page>
  );
}
