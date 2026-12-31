import { Link } from 'react-router-dom';
import { ArrowRight, ShieldCheck, AlertTriangle, Activity } from 'lucide-react';
import { Page, Card, RiskGauge, StatusBadge, Disclosure } from '../components/ui';
import { riskIndices, frameworks, domains, alerts } from '../data';

export default function ExecutiveSummary() {
  const headline = riskIndices.slice(0, 5);
  const ambers = domains.filter(d => d.status !== 'GREEN');
  return (
    <Page title="Executive Summary" subtitle="Historical demonstration fixture · baseline 2026-10-26 · not a current 24-hour observation">
      <div className="grid md:grid-cols-3 gap-4">
        <Card title="Overall posture">
          <div className="flex items-center gap-3">
            <ShieldCheck className="w-10 h-10 text-emerald-600" />
            <div>
              <div className="text-lg font-semibold">SIMULATED · ELEVATED-BASELINE</div>
              <div className="text-xs text-slate-500">Safeguard mode: simulated fixture flag only</div>
            </div>
          </div>
        </Card>
        <Card title="GIEN-ZTAI-02">
          <div className="text-lg font-semibold">SIMULATED — 100% marked closed</div>
          <div className="text-xs text-slate-500">Fixture count only · no remediation system is connected</div>
        </Card>
        <Card title="Constitutional invariants">
          <div className="text-lg font-semibold">SIMULATED — 0 violations</div>
          <div className="text-xs text-slate-500">Illustrative fixture · no live proof verifier is connected</div>
        </Card>
      </div>

      <Card title="Headline risk indices">
        <div className="grid grid-cols-2 md:grid-cols-5 gap-2">
          {headline.map(r => (
            <div key={r.id} className="text-center">
              <RiskGauge value={r.value} thresholds={r.thresholds} label={r.label} />
              <div className="text-xs font-medium">{r.label}</div>
            </div>
          ))}
        </div>
      </Card>

      <div className="grid md:grid-cols-2 gap-4">
        <Card title="Illustrative fixture events">
          <ul className="space-y-2 text-sm">
            <li className="flex gap-2"><Activity className="w-4 h-4 shrink-0 text-emerald-600 mt-0.5" />SIMULATED: ZTAI-02 fixture marks 25/25 findings closed; no live remediation feed is connected.</li>
            <li className="flex gap-2"><AlertTriangle className="w-4 h-4 shrink-0 text-amber-600 mt-0.5" />SIMULATED: SCP v3.0 fixture records a 4-minute SLA overrun; no live event feed is connected.</li>
            <li className="flex gap-2"><Activity className="w-4 h-4 shrink-0 text-emerald-600 mt-0.5" />SIMULATED: vkFMv3 fixture marks rotation as propagated; no production key service is connected.</li>
          </ul>
        </Card>
        <Card title="AMBER domain fixture states">
          {ambers.length === 0 ? <div className="text-sm text-slate-500">All control domains GREEN.</div> : (
            <ul className="space-y-2 text-sm">
              {ambers.map(d => (
                <li key={d.id} className="flex items-center justify-between gap-2">
                  <span>{d.id} — {d.name}</span>
                  <StatusBadge status={d.status} />
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>

      <Disclosure min="engineering">
        <Card title="Engineering rollup">
          <div className="grid sm:grid-cols-2 gap-3 text-sm">
            <div>Framework rows: {frameworks.length} SIMULATED fixtures</div>
            <div>OPA fixture violation count: {frameworks.reduce((s, f) => s + f.opaViolations, 0)}</div>
            <div>OSCAL SSP/AR: fixture flags only · not validated</div>
            <div>Merkle example: static placeholder · not independently verified</div>
          </div>
        </Card>
      </Disclosure>

      <div className="flex gap-2 flex-wrap">
        <Link to="/telemetry" className="inline-flex items-center gap-1 text-sm text-sky-600 hover:underline">View full telemetry <ArrowRight className="w-3 h-3" /></Link>
        <Link to="/export" className="inline-flex items-center gap-1 text-sm text-sky-600 hover:underline">Prepare internal simulation export <ArrowRight className="w-3 h-3" /></Link>
      </div>
    </Page>
  );
}
