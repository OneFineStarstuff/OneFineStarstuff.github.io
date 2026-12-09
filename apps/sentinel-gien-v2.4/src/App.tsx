import React from 'react';
import telemetry from '../data/daily_telemetry.json';
import { EaipInspector } from './components/EaipInspector';
import {
  OscalCompliancePanel,
  PqcLedgerPanel,
  PromptArchitectPanel,
  SystemicRiskPanel,
  VoiceCommanderEStop,
  ZkmlHealthPanel,
} from './components/Panels';
import { TelemetryCharts } from './components/TelemetryCharts';

const App: React.FC = () => (
  <div className="min-h-screen bg-slate-100 text-slate-900">
    <header className="bg-slate-900 text-white px-6 py-4 space-y-1">
      <h1 className="text-lg font-bold">
        Sentinel / GIEN v2.4 — Simulation Console [FICTIONAL]
      </h1>
      <p className="text-xs text-slate-300">
        SIMULATED — PLACEHOLDER VALUES ONLY — NOT LIVE MEASUREMENTS. Fixture
        source: {telemetry.source.reference} ({telemetry.source.window_start_utc}{' '}
        to {telemetry.source.window_end_utc}). No TPM/TEE hardware, S3 Object
        Lock, PQC signing, zkML, Kubernetes, RAG or containment actuator is
        connected.
      </p>
    </header>
    <main className="max-w-5xl mx-auto px-4 py-6 space-y-6">
      <SystemicRiskPanel />
      <TelemetryCharts />
      <ZkmlHealthPanel />
      <PqcLedgerPanel />
      <OscalCompliancePanel />
      <EaipInspector />
      <VoiceCommanderEStop />
      <PromptArchitectPanel />
    </main>
    <footer className="px-6 py-4 text-xs text-slate-500">
      Fictional governance simulation aligned with the repository&apos;s
      fictional GIEN dossier series. This application measures nothing and
      actuates nothing.
    </footer>
  </div>
);

export default App;
