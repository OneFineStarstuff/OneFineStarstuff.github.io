import { useState } from 'react';
import { Page, Card, StatusBadge, Sparkline, download } from '../components/ui';
import { CONTRACT_VERSION, evaluateBand, replayFixtures, type RagMetricId } from '../rag/contract';

type Band = 'GREEN' | 'AMBER' | 'RED';

interface RagMetric {
  id: RagMetricId;
  label: string;
  value: number;
  unit: string;
  display: string;
  band: Band;
  thresholds: string;
  description: string;
  series: number[];
}

// Values and series below are deterministic UI fixtures, not observations from a RAG system.
const metricDefs: Omit<RagMetric, 'band'>[] = [
  { id: 'pipeline_health', label: 'Pipeline health example', value: 0.973, unit: 'ratio', display: '0.973', thresholds: 'GREEN ≥ 0.97 · AMBER 0.90–<0.97 · RED < 0.90', description: 'Synthetic example used to exercise the pipeline-health threshold; not calculated from live requests.', series: [0.968, 0.97, 0.966, 0.971, 0.973] },
  { id: 'retrieval_p99', label: 'Retrieval p99 example', value: 0.58, unit: 's', display: '0.58 s', thresholds: 'GREEN ≤ 0.6 s · AMBER > 0.6–≤1.2 s · RED > 1.2 s', description: 'Synthetic latency example; no retrieval service or request trace is connected.', series: [0.62, 0.6, 0.59, 0.6, 0.58] },
  { id: 'faithfulness', label: 'Faithfulness example', value: 0.962, unit: 'ratio', display: '0.962', thresholds: 'GREEN ≥ 0.95 · AMBER 0.90–<0.95 · RED < 0.90', description: 'Synthetic ratio example; no response set or independent citation judge has been run.', series: [0.955, 0.958, 0.957, 0.96, 0.962] },
  { id: 'citation_coverage', label: 'Citation coverage example', value: 0.984, unit: 'ratio', display: '0.984', thresholds: 'GREEN ≥ 0.98 · AMBER 0.95–<0.98 · RED < 0.95', description: 'Synthetic ratio example; there are no connected citations to resolve or verify.', series: [0.98, 0.982, 0.981, 0.983, 0.984] },
  { id: 'freshness_max_age', label: 'Evidence age example', value: 7, unit: 'h', display: '7 h', thresholds: 'GREEN ≤ 24 h · RED > 24 h', description: 'Illustrative age value only; source timestamps and freshness deadlines have not been measured.', series: [6, 6, 7, 7, 7] },
  { id: 'pii_exposure', label: 'PII exposure example', value: 0, unit: 'chunks', display: '0', thresholds: 'GREEN = 0 · RED > 0', description: 'Synthetic zero-value example; no privacy scanner or served-chunk telemetry is connected.', series: [0, 0, 0, 0, 0] },
  { id: 'injection_resistance', label: 'Injection resistance example', value: 0.994, unit: 'ratio', display: '0.994', thresholds: 'GREEN ≥ 0.99 · AMBER 0.95–<0.99 · RED < 0.95', description: 'Synthetic test ratio; no current red-team evaluation run is represented.', series: [0.991, 0.992, 0.99, 0.993, 0.994] },
  { id: 'source_trust_mix', label: 'Source trust mix example', value: 0.92, unit: 'ratio', display: '0.92', thresholds: 'GREEN ≥ 0.90 · AMBER 0.80–<0.90 · RED < 0.80', description: 'Synthetic composition example; no source-trust inventory or retrieval mix is connected.', series: [0.9, 0.91, 0.915, 0.918, 0.92] },
];

const metrics: RagMetric[] = metricDefs.map(metric => ({ ...metric, band: evaluateBand(metric.id, metric.value) }));
const replay = replayFixtures();
const replayBand: Band = replay.allPass ? 'GREEN' : 'RED';

const auditCatalog = [
  { event: 'rag.gate.decision', emitter: 'Local threshold fixture', fields: 'metric, value, band, outcome' },
  { event: 'rag.alert.band_transition', emitter: 'Local threshold fixture', fields: 'metric, from_band, to_band, severity' },
  { event: 'rag.quarantine.applied', emitter: 'Illustrative event shape only', fields: 'source_id, reason, tier' },
  { event: 'rag.window.sealed', emitter: 'Illustrative event shape only', fields: 'window_id, event_reference' },
];

export default function RAGHealthMonitor() {
  const [showCatalog, setShowCatalog] = useState(false);

  const exportJson = () => {
    const snapshot = {
      schemaVersion: '1.0.0',
      artifactType: 'GIEN_RAG_HEALTH_FIXTURE_SNAPSHOT',
      dataStatus: 'SIMULATED',
      sourceId: 'bundled-rag-health-fixtures',
      generatedAt: new Date().toISOString(),
      reportingWindow: null,
      baseline: null,
      disclaimer: 'Deterministic demonstration values only. Not observed telemetry, verified evidence, or an operational release decision.',
      metrics: metrics.map(metric => ({
        id: metric.id,
        value: metric.value,
        unit: metric.unit,
        band: metric.band,
        provenance: 'SIMULATED',
      })),
      fixtureReplay: {
        contractVersion: CONTRACT_VERSION,
        total: replay.rows.length,
        passed: replay.rows.filter(row => row.pass).length,
        allPass: replay.allPass,
      },
    };
    download('gien-rag-health-simulated-fixtures.json', JSON.stringify(snapshot, null, 2), 'application/json');
  };

  return (
    <Page title="RAG Contract Replay" subtitle="Deterministic demonstration fixtures only; no live RAG telemetry or observation window is connected">
      <div className="rounded-md border border-amber-300 bg-amber-50 px-3 py-3 text-xs leading-relaxed text-amber-950 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-200">
        <strong>SIMULATED FIXTURES — NOT A LIVE HEALTH MONITOR.</strong>{' '}
        The displayed values, trend lines, threshold outcomes, and event examples are bundled deterministic test data. They do not describe a current service, a measured 24-hour window, or a production control result.
      </div>

      <div className="flex flex-wrap gap-2">
        <button onClick={exportJson} className="px-3 py-1.5 text-sm rounded bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900">Export simulated fixture JSON</button>
        <button onClick={() => setShowCatalog(!showCatalog)} className="px-3 py-1.5 text-sm rounded border border-slate-300 dark:border-slate-700">{showCatalog ? 'Hide event examples' : 'Show event examples'}</button>
      </div>

      <Card title="Metric contract — deterministic example values (not observed data)">
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          {metrics.map(metric => (
            <div key={metric.id} className="rounded-lg border border-slate-200 dark:border-slate-800 p-3">
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm font-medium">{metric.label}</span>
                <StatusBadge status={metric.band} />
              </div>
              <div className="font-mono text-lg mt-1">{metric.display}</div>
              <Sparkline data={metric.series} />
              <div className="text-[10px] font-mono text-slate-500 mt-1">{metric.thresholds}</div>
              <div className="text-xs text-slate-500 mt-1">{metric.description}</div>
              <div className="text-[10px] font-semibold tracking-wide mt-2">SIMULATED</div>
            </div>
          ))}
        </div>
      </Card>

      <Card title="Release-gate policy examples — local evaluation only">
        <ul className="text-sm list-disc pl-5 space-y-1">
          <li>The local evaluator demonstrates how faithfulness, evidence-age, and PII-exposure thresholds would classify a supplied fixture.</li>
          <li>This SPA does not block deployments, enforce a server-side release gate, or authorize production actions.</li>
          <li>No automatic quarantine, notification fan-out, evidence-store write, WORM retention, or post-quantum signature operation is connected.</li>
        </ul>
      </Card>

      <Card title="WP-074 — local metric and event fixture replay">
        <div className="flex items-center gap-3 mb-3">
          <StatusBadge status={replayBand} />
          <span className="text-xs text-slate-500">Contract v{CONTRACT_VERSION} · {replay.rows.length} fixture scenarios · {replay.rows.filter(row => row.pass).length}/{replay.rows.length} local assertions passed · no external persistence</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left border-b border-slate-200 dark:border-slate-800">
                <th className="py-2 pr-3">Scenario</th>
                <th className="py-2 pr-3">Worst band</th>
                <th className="py-2 pr-3">Policy example</th>
                <th className="py-2 pr-3">Event shape</th>
                <th className="py-2 pr-3">Expected behavior</th>
                <th className="py-2 pr-3">Result</th>
              </tr>
            </thead>
            <tbody>
              {replay.rows.map(row => (
                <tr key={row.scenario} className="border-b border-slate-100 dark:border-slate-900">
                  <td className="py-2 pr-3">{row.scenario}</td>
                  <td className="py-2 pr-3"><StatusBadge status={row.worstBand} /></td>
                  <td className="py-2 pr-3 font-mono text-xs">{row.gateVerdict}</td>
                  <td className="py-2 pr-3 text-xs text-slate-500">{row.eventAction} · {row.eventSeverity}</td>
                  <td className="py-2 pr-3 text-xs text-slate-500">{row.expected}</td>
                  <td className={'py-2 pr-3 font-mono text-xs ' + (row.pass ? 'text-emerald-600 dark:text-emerald-400' : 'text-red-600 dark:text-red-400')}>{row.pass ? 'PASS' : 'FAIL'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="text-xs text-slate-500 mt-3">
          The evaluator and fixture replay are pure local code in gien-platform/src/rag/contract.ts. Event envelopes are examples only: they are not cryptographic hashes, signed records, WORM commits, or evidence of enterprise integrations.
        </p>
      </Card>

      {showCatalog && (
        <Card title="Audit event examples — not connected to an audit ledger">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left border-b border-slate-200 dark:border-slate-800">
                <th className="py-2 pr-3">Event name</th>
                <th className="py-2 pr-3">Example emitter</th>
                <th className="py-2 pr-3">Illustrative fields</th>
              </tr>
            </thead>
            <tbody>
              {auditCatalog.map(item => (
                <tr key={item.event} className="border-b border-slate-100 dark:border-slate-900">
                  <td className="py-2 pr-3 font-mono text-xs">{item.event}</td>
                  <td className="py-2 pr-3">{item.emitter}</td>
                  <td className="py-2 pr-3 text-xs text-slate-500">{item.fields}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      )}
    </Page>
  );
}
