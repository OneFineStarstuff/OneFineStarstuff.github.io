import { Page, Card } from '../components/ui';
import {
  DEFAULT_SOURCE_REGISTRY,
  resolveConnectorReadiness,
  validateSourceRegistry,
} from '../lib/sourceRegistry.mjs';

const fixtureSources = [
  { id: 'fixture-eu-ai-act-annex-iv', label: 'EU AI Act — technical documentation', category: 'Regulatory reference example', description: 'Illustrative label for a public regulatory source; no document is connected.' },
  { id: 'fixture-nist-ai-rmf', label: 'NIST AI RMF', category: 'AI risk framework example', description: 'Illustrative label for a framework reference; no retrieval or freshness check has run.' },
  { id: 'fixture-board-minutes', label: 'Board minutes', category: 'Internal document placeholder', description: 'Synthetic placeholder only; it does not represent actual board records.' },
  { id: 'fixture-hkma-ai2', label: 'HKMA AI²', category: 'Regulatory reference example', description: 'Illustrative label; source version, license, and currency have not been assessed.' },
  { id: 'fixture-incident-record', label: 'Incident record', category: 'Internal incident placeholder', description: 'Synthetic placeholder only; no incident-management system is connected.' },
];

const registryErrors = validateSourceRegistry(DEFAULT_SOURCE_REGISTRY);
const connectorReadiness = resolveConnectorReadiness(DEFAULT_SOURCE_REGISTRY);

export default function RAGDataAudit() {
  return (
    <Page title="RAG Data Audit" subtitle="Source-registry readiness, provenance boundaries, and audit preparation">
      <Card title="Source strategy and connector readiness">
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-sm">
          <div className="rounded border border-slate-200 dark:border-slate-700 p-3">
            <div className="text-xs text-slate-500">Source strategy</div>
            <div className="font-semibold mt-1">{DEFAULT_SOURCE_REGISTRY.strategyStatus}</div>
          </div>
          <div className="rounded border border-slate-200 dark:border-slate-700 p-3">
            <div className="text-xs text-slate-500">Connector readiness</div>
            <div className="font-semibold mt-1">{connectorReadiness}</div>
          </div>
          <div className="rounded border border-slate-200 dark:border-slate-700 p-3">
            <div className="text-xs text-slate-500">Ingestion</div>
            <div className="font-semibold mt-1">{DEFAULT_SOURCE_REGISTRY.ingestionEnabled ? 'ENABLED' : 'DISABLED'}</div>
          </div>
        </div>
        <div className="mt-3 rounded-md border border-amber-300 bg-amber-50 px-3 py-3 text-xs leading-relaxed text-amber-950 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-200">
          <strong>NOT CONFIGURED — NO LIVE SOURCE CONNECTED.</strong>{' '}
          {DEFAULT_SOURCE_REGISTRY.reason}{' '}
          No source documents, telemetry backend, ingestion job, privacy scanner, or evidence verifier is connected to this demonstrator.
        </div>
        {registryErrors.length > 0 && (
          <p className="mt-2 text-xs text-red-700 dark:text-red-300">Source registry validation failed: {registryErrors.join('; ')}</p>
        )}
      </Card>

      <Card title="Illustrative source labels — not ingested records">
        <p className="text-xs text-slate-500 mb-3">
          These labels exercise the audit interface only. They do not point to real object-store paths or prove document availability, licensing, freshness, integrity, or permission to process.
        </p>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left border-b border-slate-200 dark:border-slate-800">
                <th className="py-2 pr-3">Fixture reference</th>
                <th className="py-2 pr-3">Category</th>
                <th className="py-2 pr-3">Provenance</th>
                <th className="py-2 pr-3">License</th>
                <th className="py-2 pr-3">Freshness</th>
                <th className="py-2 pr-3">Privacy review</th>
              </tr>
            </thead>
            <tbody>
              {fixtureSources.map(source => (
                <tr key={source.id} className="border-b border-slate-100 dark:border-slate-900">
                  <td className="py-2 pr-3">
                    <div className="font-mono text-xs">{source.id}</div>
                    <div className="font-medium">{source.label}</div>
                    <div className="text-xs text-slate-500">{source.description}</div>
                  </td>
                  <td className="py-2 pr-3 text-xs">{source.category}</td>
                  <td className="py-2 pr-3"><span className="rounded bg-slate-100 dark:bg-slate-800 px-2 py-1 text-xs">SIMULATED</span></td>
                  <td className="py-2 pr-3 text-xs">NOT ASSESSED</td>
                  <td className="py-2 pr-3 text-xs">NOT MEASURED</td>
                  <td className="py-2 pr-3 text-xs">NOT ASSESSED</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      <Card title="Bias and representativeness assessment — not run">
        <div className="text-sm text-slate-600 dark:text-slate-300">
          No embedding corpus, retrieval sample, evaluation labels, or language-stratified test set is connected. Consequently, no operational bias finding or impact conclusion is available. The previous example cluster flag is not treated as a measured finding.
        </div>
        <div className="mt-3 grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
          <div className="rounded border border-slate-200 dark:border-slate-700 p-3"><div className="text-slate-500">Evaluation corpus</div><strong>NOT CONNECTED</strong></div>
          <div className="rounded border border-slate-200 dark:border-slate-700 p-3"><div className="text-slate-500">Language-stratified tests</div><strong>NOT RUN</strong></div>
          <div className="rounded border border-slate-200 dark:border-slate-700 p-3"><div className="text-slate-500">Impact conclusion</div><strong>NOT AVAILABLE</strong></div>
        </div>
      </Card>
    </Page>
  );
}
