import { useEffect, useState } from 'react';
import { NavLink, Route, Routes } from 'react-router-dom';
import { ScrollText, LayoutDashboard, Info, Scale, Activity } from 'lucide-react';
import ClassificationBanner from './components/ClassificationBanner';
import ThemeToggle from './components/ThemeToggle';
import Footer from './components/Footer';
import Dashboard from './pages/Dashboard';
import BriefingViewer from './pages/BriefingViewer';
import Compliance from './pages/Compliance';
import Drills from './pages/Drills';
import { Role } from './types/gien';

export default function App() {
  const [dark, setDark] = useState(false);
  const [role, setRole] = useState<Role>('supervisor');

  useEffect(() => {
    document.documentElement.classList.toggle('dark', dark);
  }, [dark]);

  const nav = [
    { to: '/', label: 'Dashboard', icon: <LayoutDashboard size={16} /> },
    { to: '/briefing', label: 'Daily Brief', icon: <ScrollText size={16} /> },
    { to: '/compliance', label: 'Compliance', icon: <Scale size={16} /> },
    { to: '/drills', label: 'Drills', icon: <Activity size={16} /> },
    { to: '/about', label: 'About', icon: <Info size={16} /> }
  ];

  return (
    <div className="min-h-screen bg-white text-slate-900 dark:bg-slate-900 dark:text-slate-100">
      <ClassificationBanner />
      <header className="flex items-center justify-between px-4 py-3 border-b border-slate-200 dark:border-slate-700">
        <nav className="flex gap-4" aria-label="Primary">
          {nav.map((n) => (
            <NavLink
              key={n.to}
              to={n.to}
              end={n.to === '/'}
              className={({ isActive }) =>
                'inline-flex items-center gap-1.5 text-sm font-medium ' +
                (isActive ? 'underline underline-offset-4' : 'hover:underline')
              }
            >
              {n.icon} {n.label}
            </NavLink>
          ))}
        </nav>
        <ThemeToggle dark={dark} onToggle={() => setDark(!dark)} />
      </header>
      <main className="max-w-5xl mx-auto px-4 py-6">
        <Routes>
          <Route path="/" element={<Dashboard role={role} />} />
          <Route path="/briefing" element={<BriefingViewer role={role} onRoleChange={setRole} />} />
          <Route path="/compliance" element={<Compliance role={role} />} />
          <Route path="/drills" element={<Drills role={role} />} />
          <Route path="/about" element={<About />} />
        </Routes>
      </main>
      <Footer />
    </div>
  );
}

function About() {
  return (
    <div className="space-y-4">
      <h1 className="text-2xl font-bold">About this console</h1>
      <p className="text-sm">
        Phase 2 is delivered through the CI trust and knowledge backbone. M4 (WP-110) delivered
        regulator-ready exports and the OPA-Rego promotion gate policy; M3 (WP-108) the compliance
        matrix (18 simulated regimes) and the drills register; M2 (WP-106) evidence drawers with honest
        root-recomputability semantics and the Merkle inspector; M1 (WP-102) the static shell and
        briefing viewer. WP-114 added the CI trust and knowledge backbone (determinism lint and
        Playwright invariants, bands-bound p(doom) test, reproducible build gate, accessible
        Sparkline, checksum-pinned OPA bundles, OSCAL diff focus, glossary, constitution, and
        crosswalk with validator). WP-116 records the ANSM profile promotion from advisory to
        enforced (PROMO-R11 college adjudication, 2026-11-19, with zero gate denies) and upgrades
        the Dashboard fixture to dossier-2026-321 (dossier-2026-318 retained as archive). WP-117
        upgrades the briefing, evidence, and Dashboard fixtures to the sealed dossier-2026-324
        lineage (weekly G-SRI/S_sys series embedded in the evidence payloads; dossier-2026-318
        and -321 retained as archives). WP-119 wired the dormant WP-114 backbone into CI enforcement (gien-trust-gates with determinism, crosswalk, OSCAL-diff, reproducible-build, and e2e watermark/p(doom) gates, plus the OPA pin-quorum proposal workflow, the determinism scan, and docs/ci-trust-gates.md). WP-121 upgrades the briefing, evidence, and Dashboard fixtures to the sealed dossier-2026-330 lineage (inline G-SRI/S_sys/p(doom) daily-close series embedded in the evidence payloads; dossier-2026-318, -321, and -324 retained as archives). WP-134 upgrades the briefing, evidence, and Dashboard fixtures to the sealed dossier-2026-336 lineage (inline G-SRI/S_sys/p(doom) daily-close series embedded in the evidence payloads; dossier-2026-318, -321, -324, and -330 retained as archives). WP-161 upgrades the briefing, evidence, and Dashboard fixtures to the sealed dossier-2026-342 lineage (inline G-SRI/S_sys/p(doom) daily-close series embedded in the evidence payloads across GIEN-DOSSIER-2026-338 through -342, with the dossier-339 point taken from the flagged pre-window-close provisional filing per runbook A-06; dossier-2026-318, -321, -324, -330, and -336 retained as archives). WP-172 upgrades the briefing, evidence, and Dashboard fixtures to the sealed dossier-2026-346 lineage (inline series extended through the sealed weekly aggregation GIEN-DOSSIER-2026-346; dossier-2026-342 retained as archive). WP-179 upgrades the briefing, evidence, Dashboard, and export provenance to the sealed dossier-2026-348 lineage (inline series extended through the sealed Sunday light-cycle and Monday college-resumption closes; dossier-2026-346 retained as archive). WP-188 upgrades the briefing, evidence, Dashboard, and export provenance to the sealed dossier-2026-351 lineage (inline series extended through the sealed Thursday normal-edition closes; dossier-2026-348 retained as archive). WP-199 upgrades the briefing, evidence, Dashboard, and export provenance to the sealed dossier-2026-355 lineage (inline series extended through the sealed Sunday light-cycle and Monday college-resumption closes; dossier-2026-351 retained as archive). WP-201 upgrades the briefing, evidence, Dashboard, and export provenance to the sealed dossier-2026-356 lineage (inline series extended through the sealed Tuesday normal-edition close; dossier-2026-355 retained as archive). WP-203 upgrades the briefing, evidence, Dashboard, and export provenance to the sealed dossier-2026-358 lineage (inline series extended through the sealed Wednesday and Thursday normal-edition closes; dossier-2026-356 retained as archive). WP-204 upgrades the briefing, evidence, Dashboard, and export provenance to the sealed dossier-2026-359 lineage (inline series extended through the sealed Friday normal-edition close; dossier-2026-358 retained as archive). Omega-GAR was not restated in that Friday dossier, so the fixture does not carry those figures forward. WP-209 upgrades the briefing, evidence, Dashboard, and export provenance to the sealed dossier-2026-361 lineage (Sunday light-cycle close, with the sealed Saturday weekly-aggregation point kept beside the Friday point it repeats; dossier-2026-359 retained as archive). WP-212 upgrades the briefing, evidence, Dashboard, and export provenance to the sealed dossier-2026-362 lineage (Monday normal edition, college votes resumed; dossier-2026-361 retained as archive). WP-220 upgrades the briefing, evidence, Dashboard, and export provenance to the sealed dossier-2026-364 lineage (Wednesday normal edition; dossier-2026-362 retained as archive). WP-218 upgrades the latest briefing, evidence, Dashboard, and export provenance to the sealed dossier-2026-365 lineage (Thursday normal edition). WP-222 upgrades the latest briefing, evidence, Dashboard, and export provenance to the sealed GIEN-DOSSIER-2027-001 lineage (Friday normal edition; the sealed Thursday close stays in the series; dossier-2026-365 retained as archive). WP-224 upgrades the latest briefing, evidence, Dashboard, and export provenance to the sealed GIEN-DOSSIER-2027-002 lineage (Saturday weekly aggregation; sub-indices that the Saturday file did not restate stay at the Friday values and are marked not restated; dossier-2027-001 retained as archive).
      </p>
      <p className="text-sm">
        Role-based progressive disclosure: the Supervisor/Regulator view shows bands and outcomes; the
        Governance Engineer view unseals hashes and full notes; the Educational view adds learning notes.
        Exports follow the same gating.
      </p>
      <p className="text-sm">
        Shared band thresholds (WP-108): webapp/src/data/bands.json is the single machine-readable
        threshold source, consumed by src/lib/bands.ts and by telemetry/gsri_monitor.py.
      </p>
    </div>
  );
}
