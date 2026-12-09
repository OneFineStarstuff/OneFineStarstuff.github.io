import React from 'react';
import telemetry from '../../data/daily_telemetry.json';

const RISK_SNAPSHOT = [
  { metric: 'G-SRI', value: telemetry.indices.g_sri },
  { metric: 'C-SRI', value: telemetry.indices.c_sri },
  { metric: 'G-SRI-VII', value: telemetry.indices.g_sri_vii },
  { metric: 'A-SRI', value: telemetry.indices.a_sri },
  { metric: 'P-SRI', value: telemetry.indices.p_sri },
  { metric: 'CGR-I', value: telemetry.indices.cgr_i },
  { metric: 'CCR-I', value: telemetry.indices.ccr_i },
];
const maximum = Math.max(...RISK_SNAPSHOT.map((item) => item.value), 1);

export const TelemetryCharts: React.FC = () => (
  <div className="grid grid-cols-1 gap-6">
    <section className="bg-white p-5 rounded-lg border shadow-sm">
      <h3 className="font-bold text-sm mb-1">Systemic-risk index snapshot [FICTIONAL / SIMULATED]</h3>
      <p className="text-xs text-slate-600 mb-4">One end-of-window snapshot from {telemetry.source.reference}; no hourly series was supplied.</p>
      <div className="space-y-3" aria-label="Simulated systemic risk index values">
        {RISK_SNAPSHOT.map((item) => (
          <div key={item.metric} className="grid grid-cols-[7rem_1fr_3rem] items-center gap-3 text-xs">
            <span className="font-mono text-slate-600">{item.metric}</span>
            <div className="h-3 rounded bg-slate-100 overflow-hidden" aria-hidden="true">
              <div className="h-full rounded bg-slate-500" style={{ width: `${(item.value / maximum) * 100}%` }} />
            </div>
            <span className="text-right tabular-nums">{item.value.toFixed(1)}</span>
          </div>
        ))}
      </div>
      <p className="text-xs text-amber-800 mt-4">Values are fixture data, not live risk measurements or validated probability estimates.</p>
    </section>
    <section className="bg-white p-5 rounded-lg border shadow-sm text-sm">
      <h3 className="font-bold text-sm mb-2">Proof and attestation snapshot [SIMULATED]</h3>
      <p>zkML success: {telemetry.zkml.proof_success_pct}% · p99 proving latency: {telemetry.zkml.proof_p99_seconds}s · Disparate Impact Ratio: {telemetry.zkml.disparate_impact_ratio}</p>
      <p>RTEE nodes: {telemetry.attestation.coherent_node_count}/{telemetry.attestation.node_count} · attestation density: {telemetry.attestation.density_pct}%</p>
      <p className="text-xs text-amber-800 mt-2">Neither row is evidence of live proof validity, fairness or hardware attestation.</p>
    </section>
  </div>
);
