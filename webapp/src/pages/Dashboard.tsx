import { Link } from 'react-router-dom';
import { ArrowRight, Landmark, ShieldCheck, Scale, Activity } from 'lucide-react';
import { DOSSIER_2027_002, DOSSIER_2027_002_HEADLINES, DOSSIER_2027_002_PROVENANCE } from '../data/dossier-2027-002';
import { REGIMES } from '../data/regimes';
import { Role } from '../types/gien';

interface Props { role: Role; }

export default function Dashboard({ role }: Props) {
  const d = DOSSIER_2027_002;
  const h = DOSSIER_2027_002_HEADLINES;
  const p = DOSSIER_2027_002_PROVENANCE;
  const provenanceLine = `Source: ${p.source} | ${p.dossierId} | Window: ${p.window} | ${p.label}`;
  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-bold">Executive Summary - GIEN Supervisory Console</h1>
      <p className="text-sm text-slate-600 dark:text-slate-300">
        Rendering layer over the daily dossier corpus. Current fixture: {d.dossierId} ({d.window}).
      </p>
      <p className="rounded-md border border-amber-400 bg-amber-50 dark:bg-amber-950/40 px-3 py-2 text-xs font-semibold text-amber-900 dark:text-amber-200" role="note">
        {p.label}. Values below are sealed simulation fixtures, not live telemetry and not evidence.
      </p>
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="rounded-lg border border-green-300 dark:border-green-700 p-4">
          <p className="text-xs uppercase tracking-wide text-slate-500 dark:text-slate-400">Systemic risk</p>
          <p className="text-2xl font-bold font-mono">{h.systemicRisk.label}</p>
          <p className="text-sm text-slate-600 dark:text-slate-300">{h.systemicRisk.detail}</p>
          <p className="mt-2 text-[11px] text-slate-500 dark:text-slate-400">{provenanceLine}</p>
        </div>
        <div className="rounded-lg border border-green-300 dark:border-green-700 p-4">
          <p className="text-xs uppercase tracking-wide text-slate-500 dark:text-slate-400">Attestation</p>
          <p className="text-2xl font-bold font-mono">{h.attestation.label}</p>
          <p className="text-sm text-slate-600 dark:text-slate-300">{h.attestation.detail}</p>
          <p className="mt-2 text-[11px] text-slate-500 dark:text-slate-400">{provenanceLine}</p>
        </div>
        <div className="rounded-lg border border-green-300 dark:border-green-700 p-4">
          <p className="text-xs uppercase tracking-wide text-slate-500 dark:text-slate-400">zkML pipeline</p>
          <p className="text-2xl font-bold font-mono">{h.zkml.label}</p>
          <p className="text-sm text-slate-600 dark:text-slate-300">{h.zkml.detail}</p>
          <p className="mt-2 text-[11px] text-slate-500 dark:text-slate-400">{provenanceLine}</p>
        </div>
      </div>
      <div className="flex flex-wrap gap-4">
        <Link to="/briefing" className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-slate-900 text-white dark:bg-white dark:text-slate-900 font-medium">
          Open the daily brief <ArrowRight size={16} />
        </Link>
        <Link to="/compliance" className="inline-flex items-center gap-2 px-4 py-2 rounded-md border border-slate-300 dark:border-slate-600 text-sm font-medium">
          <Scale size={16} /> Compliance matrix ({REGIMES.length} regimes)
        </Link>
        <Link to="/drills" className="inline-flex items-center gap-2 px-4 py-2 rounded-md border border-slate-300 dark:border-slate-600 text-sm font-medium">
          <Activity size={16} /> Drills register
        </Link>
        <span className="inline-flex items-center gap-2 px-4 py-2 rounded-md border border-slate-300 dark:border-slate-600 text-sm">
          <ShieldCheck size={16} /> {d.continuityProtocols}
        </span>
        <span className="inline-flex items-center gap-2 px-4 py-2 rounded-md border border-slate-300 dark:border-slate-600 text-sm">
          <Landmark size={16} /> Alert level: {d.alertLevel}
        </span>
      </div>
      {role === 'educational' && (
        <p className="text-sm text-slate-600 dark:text-slate-300">
          Learning path: start with the daily brief, then open an evidence drawer on any index to see how it
          maps to control domains and a sealed artefact, run the Merkle inspector, and browse the compliance
          matrix and drills register.
        </p>
      )}
    </div>
  );
}
