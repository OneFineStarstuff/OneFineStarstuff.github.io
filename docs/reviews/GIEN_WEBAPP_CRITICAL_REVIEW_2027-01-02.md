# GIEN Governance Web App — Critical Review, 2 January 2027

**Subject:** the GIEN Governance Web Application at `webapp/` (React 18 + TypeScript, Vite 5, Tailwind 3, React Router 7, Lucide, jsPDF), reviewed at `main` commit `316f525`, and re-verified at `main` commit `44aafa9` after WP-224 (PR #460) upgraded the fixtures to GIEN-DOSSIER-2027-002 during the review.
**Revision note (2 January 2027):** WP-224 landed on `main` as `44aafa9` while this review was in review. It moved the Dashboard, briefing, evidence and export provenance to GIEN-DOSSIER-2027-002. The fixture-lag finding, the affected evidence references and the file map below have been reconciled to `44aafa9`; the axe audit was re-run on the rebuilt app with the `wcag22a` tag included and the results are unchanged. Every other finding still holds at `44aafa9`.
**Framing:** this is a fictional supervisory console. Its honesty model — every value is a rendering of a sealed simulated dossier corpus, never live telemetry — is a design asset and is judged here as such. The review asks whether the app is an A+ *regulator-facing supervisory dashboard* within that framing.
**Method:** every source file in `webapp/src`, `webapp/phase1`, `webapp/README.md`, `webapp/CHANGELOG.md`, the e2e specs and the trust-gate workflow was read; the app was built and served locally; every route was run through axe-core 4.10.2 (tags `wcag2a`, `wcag2aa`, `wcag21a`, `wcag21aa`, `wcag22a`, `wcag22aa`, `best-practice`) at 1280×900 and 375×812 in headless Chromium 131; the evidence drawer, export menu, theme toggle and role switch were driven by keyboard and mouse; CSV, JSON and PDF exports were generated and inspected; the live GitHub Pages URLs were probed. Numbers quoted below are measured, not estimated, and the reproduction steps are at the end.

---

## Verdict at a glance

**Overall grade: C−.** The app has a genuinely good idea at its centre — a calm, labelled, provenance-first rendering of a sealed dossier — implemented with clean, strict, small TypeScript. It is not yet A+ for one blunt reason and several structural ones: **nobody can open it**. `https://onefinestarstuff.github.io/webapp/` returns the raw, unbuilt `index.html` (335 bytes, `<script type="module" src="/src/main.tsx">`), which a browser cannot execute, so the page is blank; `/webapp/briefing` returns 404; no workflow deploys `webapp/`, and `netlify.toml` builds `next-app` instead. Everything else in this review is about making the thing that is finally reachable actually trustworthy and usable.

Beneath that, the three deepest problems are: the **role model is inconsistent and leaks** (the supervisor sees full drill notes on screen and in exports while the compliance notes are redacted, and the supervisor export prints the full Merkle root that the supervisor UI truncates); the **band/threshold system is decorative** (`lib/bands.ts` is never imported, `bands.json` is not even in the bundle, every band is a string literal, and all 18 regimes, 10 domains, 13 indices and 8 drills are GREEN); and the **drills register contradicts the sealed dossier** (the app now renders GIEN-DOSSIER-2027-002 after WP-224, but the register still stops on 2026-11-17 and says DRILL-055 is "planned" for a week the dossier says is closed, and the compliance matrix still disagrees with the briefing on how many regimes exist).

| Dimension | Grade | One-line reason |
| --- | --- | --- |
| Architecture and code quality | C+ | Small, strict, readable; dead modules, duplicated contract, single bundle, no error boundary or 404 |
| Data integrity and honesty model | B− | Excellent labelling; bands not computed, role leak, stale register, regime-count mismatch, digest equals root |
| Security and privacy | B− | Static, no secrets, no XSS sinks, CSV guard; role is not a boundary, no CSP, source maps shipped, PDF banner drops "fictional" |
| Accessibility | D | Serious contrast failure, modal focus escapes, ARIA menu/tabs misuse, 375 px overflow, invisible dark-mode focus ring, untagged PDF |
| UX and information design | C− | One snapshot, all-green wall, no trend or diff, provenance noise repeated three times, About is a changelog |
| Performance and bundle | B− | 79.6 kB gzip JS is fine; 787 kB lazy PDF chain, 3.7 MB source maps, no route splitting, sequential hashing |
| Testing and CI | D+ | Seven e2e assertions, zero unit tests, brittle text pinning, dev server only, no a11y/export/perf gates |
| Deployment and reliability | F | Builds reproducibly; nothing is served; no deploy workflow; subpath and deep links break |
| Documentation | C | Phase-1 pack is good; the README is a changelog with four claims that are no longer true |
| Product strategy | C | Rich corpus, thin product: ~40% of the fixture is never rendered, no decision support |

---

## What already works — do not break it

These are real strengths and several of them are better than most "governance dashboards" ever manage.

- **The honesty model is visible everywhere.** The classification banner (`webapp/src/components/ClassificationBanner.tsx:4`), the amber provenance notice on the dashboard (`webapp/src/pages/Dashboard.tsx:20-22`), the per-card provenance line (`Dashboard.tsx:28`, `:34`, `:40`), the footer disclaimer (`webapp/src/components/Footer.tsx:4-7`), the drawer disclaimer (`webapp/src/components/EvidenceDrawer.tsx:118-120`) and the export disclaimer (`webapp/src/lib/export.ts:24-27`) all say the same thing consistently.
- **Exports carry their own label.** CSV, JSON and PDF all embed the disclaimer and the sealed root (`export.ts:38-44`, `:128-132`, `:237-255`); the PDF carries a per-page diagonal `SIMULATED DATA - NOT EVIDENCE` watermark (`export.ts:248-255`). I verified all four files by generating them as the supervisor role.
- **CSV formula-injection is guarded** (`export.ts:117-121`). This is a control most projects miss.
- **Strict TypeScript with `noUnusedLocals`, `noUnusedParameters`, `noFallthroughCasesInSwitch`** (`webapp/tsconfig.json:14-17`) and `tsc --noEmit` enforced in CI (`scripts/reproducible-build.sh:20`). The code compiles clean.
- **CI discipline is unusually serious**: every action pinned to a commit SHA, a determinism scan banning executable `Math.random` (`scripts/determinism_scan.sh:14-22`), a same-run reproducible-build gate that builds twice and compares hash lists (`scripts/reproducible-build.sh:26-34`), a fail-closed release gate that reads each job result (`github/workflows/gien-trust-gates.yml:74-118`).
- **The evidence contract is real**: 12 payloads validated against a mirrored WP-096 schema at module load (`webapp/src/pages/BriefingViewer.tsx:12`, `webapp/src/lib/evidence.ts:19-77`), with the schema file checked in at `webapp/phase1/evidence-drawer.schema.json`. The current fixture passes with zero deviations.
- **The drawer closes on Escape and on backdrop click** (`EvidenceDrawer.tsx:14-18`, `:25`) and uses `aria-haspopup="dialog"` on the trigger (`BriefingViewer.tsx:72`).
- **`prefers-reduced-motion`-free Sparkline with `role="img"` and a text summary** (`webapp/src/components/Sparkline.tsx:26-28`) — well built, if unused.
- **The app is genuinely static**: I recorded every network request on `/briefing`; the only three requests are the document, the style sheet and one script. No third-party calls, no analytics, no fonts, no telemetry.

---

## The five findings that matter most

### 1. The product is not reachable

- No workflow in `.github/workflows/` deploys `webapp/`; only `deno.yml` and `gien-trust-gates.yml` mention it, and neither publishes. `netlify.toml:1-4` builds `next-app` and publishes `.next`.
- GitHub Pages serves the repository root as-is. Probed on 2 January 2027: `https://onefinestarstuff.github.io/webapp/` → **200, 335 bytes**, body is the raw source `index.html` with `<script type="module" src="/src/main.tsx">`; `https://onefinestarstuff.github.io/webapp/src/main.tsx` → 200 `application/octet-stream`; `/webapp/briefing` → **404**; `/webapp/assets/` → 404. A browser shows a blank page.
- The same is true for the other Vite frontends (`gien-platform`, `gien-supervisory-brief`, `frontend` all ship an `index.html` pointing at `/src/main.tsx`), and the domain root is a different document entirely: `<title>RAG System — Executive Governance &amp; Status Report</title>`.
- Even once deployed, a subpath deployment would break: `vite.config.ts` sets no `base`, `main.tsx:9` uses `BrowserRouter` with no `basename`, and there is no `404.html` fallback for deep links.

This is the answer to the open question "should *live link always serves current main* be a release gate": today the live link serves nothing, so the gate has never been exercised. Fix this first; every other improvement is invisible until it is.

### 2. The role model is inconsistent and leaks

The documented contract is "Supervisor exports carry bands and outcomes only; engineer and educational exports add the full notes" (`webapp/README.md:45`, `export.ts:16-17`, `ExportMenu.tsx:92-94`). It holds for the compliance matrix and fails everywhere else:

- `webapp/src/pages/Drills.tsx:12` renders `<DrillStatusTable />` with **no role prop**, and `DrillStatusTable.tsx:32` prints the full note for every role.
- `buildDrillsDataset()` puts `d.note` in every row regardless of role (`export.ts:99`).
- I exported the drills register as Supervisor and read the files: `gien-drills-2027-001.csv` (at `316f525`; the same code path now emits the 2027-002 name) contains "Choreography v0.1 comment window closed; adjudication under way…" and the JSON meta block simultaneously says `"Export role": "bands and outcomes only"`. A supervisor-facing file contradicts its own provenance block.
- The supervisor UI truncates the Merkle root to 18 characters with "(unseal as Governance Engineer)" (`BriefingViewer.tsx:37`; the drawer does the same for digests and roots at `EvidenceDrawer.tsx:21`), yet the supervisor's compliance and drills exports print the **full 64-hex root** in `meta` (`export.ts:81`, `:109`), verified in the CSV tail.

And the boundary itself is cosmetic: all fixtures are in the client bundle, and the "unseal" is a string slice in the browser. That is fine if the product says so — but the UI's wording ("unseal as Governance Engineer") implies an access control that does not exist. This is the answer to the open question "is role gating a real access boundary or presentation mode": it is presentation mode, and the app should say that in one sentence.

### 3. The banding system is decorative

- `computeBand()` and `thresholdsFor()` exist (`webapp/src/lib/bands.ts:18-31`) and are **never imported by any component** (grep of `src/**/*.tsx` shows only `lib/export` and `lib/evidence` imported). `bands.json` is therefore not in the production bundle at all.
- Every band in every fixture is a literal: `dossier-2027-002.ts:23-35` (13 indices), `:38-49` (10 domains), `regimes.ts:30-47` (18 regimes), `drills.ts:25-32` (8 drills). Nothing checks them against `bands.json`.
- The shared vocabulary does not line up. `bands.json` keys are `p_doom_pct` (`bands.json:36`), `p_doom_kernel_pct`, `drift_sigma` (`bands.json:61`), `zkml_health_pct`, `tee_density_pct`, `di_ratio`; the evidence IDs are `p_doom`, `p_doom_kernel`, `drift` (`webapp/src/types/gien.ts:48-50`). `computeBand('p_doom', 0.05)` throws `No thresholds registered for index: p_doom` (`bands.ts:20`). The `IndexKey` union (`bands.ts:16`) and `EvidenceIndexId` (`types/gien.ts:48-50`) are disjoint.
- The one test that claims to enforce the invariant, `tests/e2e/pdoom.spec.ts:6-18`, reads `bands.json` from disk with the key `p_doom_pct` and compares the rendered percentage against it. It never asks the app to compute anything, and its regular expression (`:14`) takes the first `p(doom)` match anywhere in `body`.
- Consequence: a dashboard where every status is GREEN is not a weak signal, it is *no* signal. The system has never rendered AMBER or RED, so the colour path (`BandBadge.tsx:3-7`), the card borders and the drawer are all unexercised.

### 4. The fixture lag was closed during the review; the register still contradicts the dossier

- The latest sealed dossier is in the repository: `GIEN_Daily_Dossier_2027-01-02.md:1` (`GIEN-DOSSIER-2027-002`), `:8` window `2027-01-01 09:00 UTC → 2027-01-02 09:00 UTC`, `:9` sealed root `0x4b633aff56eba293107074efe17a297d407139c3d6ed1b5afb65599a3752791a`. At `316f525` the app still rendered `GIEN-DOSSIER-2027-001`; WP-224 (`44aafa9`, PR #460) has since moved the Dashboard, briefing, evidence and export provenance to 2027-002 (`dossier-2027-002.ts:13`, `evidence-2027-002.ts`, `watermark.spec.ts:18-19`), with sub-indices the Saturday file did not restate kept at Friday values and marked "not restated". The freshness gate and visible lag indicator are still missing: the bump is a manual transcription, so the next dossier will lag in the same way.
- The drills register ends on **17 November 2026** (`drills.ts:26`) and lists `DRILL-055 Cobalt-Trellis` as `planned` for the "live week of 2026-11-23" (`drills.ts:25`). The current dossier says the opposite: "DRILL-055 week remains CLOSED" and "37th window under the confirmed 3 m 08 s / 3 m 07 s mark" (`dossier-2027-001.ts:11`, `:47`). The two views disagree on the same screen's sibling route.
- The compliance matrix has 18 regimes (`regimes.ts:29-48`) and the briefing lists 14 (`dossier-2027-002.ts:54-58`). The matrix contains **no row for CRA or eIDAS 2.0**, both of which the dossier claims alignment with; the matrix adds FCRA/ECOA, HKMA Fintech 2030, ANSM, ICGC/GASO, Interstellar AI Governance Accord and Galactic Treaty Framework that the briefing omits.
- `webapp/README.md:16` still says "17 regimes" (it is 18) and `:19` claims "the dossier-324 domain board is rendered" — the 10 domains (`dossier-2027-002.ts:38-49`) and Omega-GAR (`:61`) are in the fixture and rendered nowhere (no reference to `.domains` or `omegaGar` in any `.tsx`).
- The dashboard's own comment says "Pages must render these from the fixture instead of hard-coding numbers from older dossiers" (`dossier-2027-001.ts:61-63`), and then hard-codes two of the three headline values: `'TEE 52/52'` (`dossier-2027-002.ts:70`) and `'99.5%'` (`:74`). Only the G-SRI label is derived (`:66`). Those two numbers have no structured field anywhere in the dossier type, so they cannot be band-checked or trended.

### 5. Accessibility is unverified and currently fails

Measured with axe-core on the built app (full table further down): one **serious** contrast failure on `/briefing` (2.56:1 for `text-slate-400` on white at 12 px, `BriefingViewer.tsx:124`), two **serious** `scrollable-region-focusable` failures at 375 px on `/compliance` and `/drills`, a **best-practice** landmark failure on every route, a modal dialog that does not take focus and lets Tab walk behind the overlay, an ARIA menu that does not take focus or support arrow keys, an ARIA tablist with no tabpanel, a 375 px layout that overflows to 484 px on every route (measured; the nav is 434 px wide and the theme toggle is clipped), and a dark-mode focus ring that computes to `rgb(16, 16, 16)` on a `#0f172a` background. None of this is checked in CI: there is no axe, Lighthouse or keyboard test anywhere in the repository.

---

## Scorecard in detail

### Architecture and code quality — C+

**Evidence.** The component set is small and legible (11 components, 4 pages, 4 lib modules, about 700 lines of non-fixture code). State is lifted sensibly to `App.tsx:14-15`. Routing is a plain five-route table (`App.tsx:51-57`). Types are explicit and shared (`types/gien.ts`).

**Weaknesses.** Three modules are dead code and are tree-shaken out of the build: `lib/bands.ts`, `lib/random.ts`, `components/Sparkline.tsx` (no imports anywhere in `src`). The evidence schema is maintained twice — once as JSON Schema (`webapp/phase1/evidence-drawer.schema.json`) and once hand-mirrored in `lib/evidence.ts:5-63` — with nothing asserting the two agree. There is no error boundary, no 404 route (`/does-not-exist` renders an empty `<main>`, verified), no per-route document title, no route-level code splitting, and no loading/empty states. `lib/export.ts` carries a typo in a doc comment (`:47`, `/*  * File stem`). `export.ts` catches nothing: `run()` in `ExportMenu.tsx:48-59` is `try/finally` with no `catch`, so a jsPDF failure becomes an unhandled rejection with no user feedback.

**What A+ requires.** One source of truth per contract (generate or validate the validator from the JSON Schema in CI); no dead modules in `src`; an error boundary and a 404 route; per-route titles; a documented module boundary (fixtures → selectors → view models → components) with the band computation living in the selector layer, not in literals.

### Data integrity and honesty model — B−

**Evidence.** The labelling is consistent and careful; the `root_recomputable: false` semantics are honest and repeated in prose (`MerkleInspector.tsx:39-42`, `README.md:61`). The evidence contract validates 12 payloads with zero deviations and the footer line reports that live (`BriefingViewer.tsx:124-126`).

**Weaknesses.** Beyond findings 2–4 above:

- The evidence chain collapses at the artefact step. `evidence-2027-002.ts:5-11` defines one `ARTIFACT` whose `digest` **is** the dossier `merkleRoot`, and `with002()` assigns it to all 12 payloads (`:54`); `evidence-2027-001.ts:5-11` does the same for the previous window. So every index's "sealed artifact" is the same object, and "digest" and "root" are the same 64-hex string. The chain the schema promises — index → band → control → artifact → Merkle root (`evidence-drawer.schema.json:5`) — has its last two links identical.
- The drawer shows the same single artefact, same digest, same root, same verification note for all 12 indices. A reader who opens two drawers learns that the drawer is templated.
- The briefing prints "Artefacts sealed: 26 / 26 (SHA-384 digests)" from a single field (`BriefingViewer.tsx:35`: `{d.artefacts} / {d.artefacts}`). It is a tautology; there is no expected count to compare against.
- The briefing's "Regulatory alignment (simulated fixture: all GREEN)" is a hard-coded string in the heading (`BriefingViewer.tsx:107`) over a list of names (`:109`) that does not come from `REGIMES`; if a regime went AMBER the heading would still say all GREEN.
- Two current-fixture notes contradict their own labels and the evidence semantics: `CGR-I` is labelled "Constitutional-grade readiness" but annotated "Compute governance risk index" (`dossier-2027-001.ts:26`), and `CCR-I` is labelled "Cryptographic governance readiness" but annotated "Cryptographic governance risk index" (`:27`); the evidence payloads describe them as "Readiness of the constitutional governance layer" and "Readiness of the PQC / WORM ledger cryptographic stack" (`evidence-2026-364.ts:89`, `:93`).
- Only 3 of 12 evidence payloads carry a series (27 points plus 2 appended, `evidence-2027-001.ts:20-24`), and the drawer renders it as numbers joined by arrows (`EvidenceDrawer.tsx:69-73`).

**What A+ requires.** Bands computed from `bands.json` at render time and asserted in CI; a per-index leaf digest and a real inclusion proof (or the removal of the inspector); a single generated fixture module derived from the dossier Markdown; consistency assertions (dossier indices ≡ evidence values ≡ bands; dossier regimes ⊆ matrix regimes); no hard-coded status strings; every claim traceable to a dossier line.

### Security and privacy — B−

**Evidence.** No backend, no secrets, no third-party requests (verified: three requests total on load), no `dangerouslySetInnerHTML`, no `eval`, no `innerHTML` (grep). Artifact paths are rendered as text, not links (`EvidenceDrawer.tsx:98`). `npm audit --omit=dev` reports 0 vulnerabilities. CSV injection guarded. Actions pinned to SHAs. `package-lock.json` is committed.

**Weaknesses.** The role model is not a boundary and the UI implies it is (finding 2). `index.html` has no Content-Security-Policy, no `referrer` policy, no `meta description`, no favicon (`index.html:3-7`). `vite.config.ts:7` sets `sourcemap: true`, so the production build emits 3.7 MB of source maps next to 1.0 MB of code — public source disclosure is harmless for an open repository, but it triples the deploy payload and is a habit worth breaking. The "TOP SECRET // SUPERVISORY EYES ONLY" banner on a public page is intentional fiction; it stays honest only while the word "FICTIONAL" travels with it. The on-screen banner includes it (`ClassificationBanner.tsx:4`); the PDF banner does not (`export.ts:195`). Each PDF does print the explicit fictional-simulation disclaimer once at the end of the table (`export.ts:240-245`), but the banner omits "FICTIONAL" and the disclaimer is not repeated per page, so a single printed page's only fiction marker is a light-grey 36 pt watermark. PDFs also carry a local-timezone `CreationDate` (`pdfinfo`: `Sat Jan 2 22:18:07 2027 +0630`), so exports are not byte-reproducible.

**What A+ requires.** A meta CSP (`default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:`), `sourcemap: false` in production, the PDF banner brought into line with the on-screen banner, an explicit sentence in the UI and README that roles are presentation-only, and a deterministic export (fixed creation date, no local timezone).

### Accessibility — D

| Where | Issue | WCAG SC | Evidence | Fix |
| --- | --- | --- | --- | --- |
| `/briefing` | Contrast 2.56:1, 12 px `text-slate-400` on white (axe: serious) | 1.4.3 | `BriefingViewer.tsx:124`; also the `—` placeholder at `:78` | Use `text-slate-600 dark:text-slate-300` |
| `/compliance`, `/drills` at 375 px | Horizontally scrollable table wrapper is not keyboard-focusable (axe: serious) | 2.1.1, 2.1.3 | `ComplianceMatrixTable.tsx:13`, `DrillStatusTable.tsx:6` | `tabIndex={0}` + `role="region"` + `aria-label` on the wrapper |
| Evidence drawer | `role="dialog" aria-modal="true"` but focus stays on the trigger; Tab moves behind the overlay (measured: escaped on the first Tab); no focus trap, no `inert` background | 4.1.2, 2.4.3 | `EvidenceDrawer.tsx:24-26` | Move focus to the heading or close button on open, trap Tab, restore focus; render the drawer in a portal outside the app root before marking the background `inert`/`aria-hidden`, or inert only the background siblings so the dialog itself stays reachable |
| Export menu | `role="menu"` with `menuitem` children but focus stays on the button, no arrow-key handling, no roving tabindex (measured) | 4.1.2 | `ExportMenu.tsx:76-97` | Implement the APG menu pattern or drop the ARIA roles and use a plain disclosure list |
| Role selector | `role="tablist"` / `role="tab"` with no `tabpanel`, no `aria-controls`, no arrow keys | 4.1.2 | `RoleSelector.tsx:13-29` | Use a radio group or toggle buttons with `aria-pressed` |
| Every route | Classification banner sits outside any landmark (axe: moderate, best-practice) | 1.3.1 | `App.tsx:31` | Wrap in `<header role="banner">` or a labelled `<aside>` |
| Every route | No skip link; `main` has no ID | 2.4.1 | `App.tsx:50` | Add a skip-to-content link and `id="main"` |
| Dark theme | Focus ring computes to `rgb(16, 16, 16)` on `#0f172a` (measured with keyboard Tab in dark mode) | 2.4.7, 1.4.11 | No `focus-visible` styles anywhere in `src` | `focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-400` |
| Tables | No `<caption>`, no `scope` on header cells, 9 columns in the drills table | 1.3.1 | `ComplianceMatrixTable.tsx:14-22`, `DrillStatusTable.tsx:7-19`, `BriefingViewer.tsx:54-59` | Add captions and `scope="col"` |
| All routes | One document title for every route; SPA navigation neither moves focus nor announces | 2.4.2, 4.1.3 | `index.html:6`; no `document.title` in `src` | Per-route `document.title`, focus the `h1` on navigation, `aria-live` route announcer |
| PDF export | Untagged, no title or language metadata (`pdfinfo`: `Tagged: no`) | 1.3.1, 3.1.1 (PDF) | `export.ts:177-258` | At minimum set title/author/subject; ideally a tagged PDF path |
| Merkle spinner | `animate-spin` with no `prefers-reduced-motion` guard | 2.3.3 (AAA) | `MerkleInspector.tsx:49` | `motion-safe:animate-spin` |
| Theme toggle | Icon-only, no `aria-pressed`; state not persisted | 4.1.2 | `ThemeToggle.tsx:7-13`, `App.tsx:14` | Add `aria-pressed` and persist to `localStorage` with `prefers-color-scheme` default |

**What A+ requires.** Zero axe violations at both viewports with WCAG 2.2 AA tags; an axe run in CI on every route and on the open drawer; a keyboard-only walkthrough test (drawer, menu, role switch, theme); a documented WCAG 2.2 AA conformance statement; tagged or print-optimised PDFs.

### UX and information design — C−

Judged for the three declared audiences, the app currently gives them one screen and three labels.

**Supervisor / Regulator.** The first screen answers "what is the state" but not "what changed", "what is at risk", "what is overdue". Every status is GREEN; the three headline cards have no links; the provenance line under each card repeats the same ~190-character window string three times (visible in the mobile capture, where it dominates each card). The dashboard has no domain board (the dossier's 10 domains are unused), no Omega-GAR, no drill outcome, no alert history. The compliance matrix is 18 rows of identical `validated / enforced / GREEN` with no filter, no sort, no search and no per-row artefact link — even though the app's own notice says "every conformance claim in a regulator-ready export must link an artefact digest" (`ComplianceMatrixTable.tsx:40-41`). The one sentence that matters most to a supervisor — "this is a simulated fixture, not live telemetry" — is present and good.

**Governance Engineer.** The engineer view unseals hashes but the evidence drawer is the same template for every index: one artefact, one digest equal to the root, one verification note. There is no raw payload view, no copy button, no download of the payload, no proof path. The Merkle inspector is pinned to an archive (`dossier-2026-318`, `evidence-2026-318` — `MerkleInspector.tsx:3-4`, `:24-27`) while the page it sits on shows 2027-001; it will always mismatch, and the prose says so. A tool that is designed to fail is a demonstration, not an inspector — and on this page it is a demonstration of a different dossier than the one on screen.

**Educational.** The educational role adds exactly one paragraph, on the dashboard only (`Dashboard.tsx:60-66`), and reveals the same notes as the engineer. There are no learning notes in the drawer (despite `App.tsx:85` claiming "the Educational view adds learning notes"), no glossary link, no walkthrough, no "start here" sequence.

**Everyone.** Role switching exists only on `/briefing` (`BriefingViewer.tsx:27`); the other four routes give no indication which role is active, and the role resets to Supervisor on every reload (measured). The theme resets too (`App.tsx:14`). The About page is a single 484-word, 3,960-character paragraph containing 17 WP numbers (`App.tsx:81`), with no version, build ID, contact, repository link or glossary anchor. On a 375 px viewport the header overflows to 484 px on all five routes and clips the theme toggle (measured; nav 434 px + toggle). The compliance and drills tables scroll horizontally with no affordance. Exports give no confirmation when a file is produced and no error if one fails.

**What A+ requires.** A "what changed since the previous window" strip on the dashboard; at least one trend view per headline index using the existing series; the domain board and Omega-GAR rendered; the compliance matrix rebuilt as a filterable, artefact-linked table with a non-GREEN state; a role switcher in the header, persisted in the URL, with the active role named on every page; an About page that explains the console in 150 words and links the glossary, constitution and changelog; a mobile layout that fits 360 px; export feedback and error handling.

### Performance and bundle — B−

Measured production build (`npm run build`, Vite 5.4.21):

| Asset | Raw | Gzip | Loaded |
| --- | --- | --- | --- |
| `index-*.js` | 255.86 kB | 79.59 kB | eagerly, on every route |
| `index-*.css` | 15.14 kB | 3.45 kB | eagerly |
| `jspdf.es.min-*.js` | 390.49 kB | 128.79 kB | on PDF export |
| `html2canvas.esm-*.js` | 201.46 kB | 48.07 kB | on PDF export (chunk graph) |
| `index.es-*.js` | 160.44 kB | 55.81 kB | on PDF export |
| `purify.es-*.js` | 35.31 kB | 13.76 kB | on PDF export |
| Source maps | ~3,700 kB | — | emitted to `dist/` |

Initial load on `/` and `/briefing` is 271,446 bytes uncompressed (document + CSS + JS), identical on every route because every page is imported eagerly (`App.tsx:7-10`). That is acceptable for a dashboard, and the lazy jsPDF split is the right idea. The weaknesses are: (a) the archive fixtures are compiled in — 4 dossier modules and 3 evidence sets are reachable from the entry graph, including `dossier-2026-318` and `evidence-2026-318` only because the Merkle inspector is pinned to them; (b) the PDF path pulls 787 kB raw / 246 kB gzip for a text-only table, because jsPDF's optional `html2canvas` and `dompurify` chunks are in its graph even though `export.ts` never calls `.html()`; (c) source maps ship; (d) `recomputeMerkleRoot` hashes sequentially in a loop (`lib/evidence.ts:99-105`) after already hashing each leaf (`MerkleInspector.tsx:25`), so the 12 leaves are hashed twice and the doc comment "leaves are hashed once" (`evidence.ts:90-91`) is wrong; (e) each dossier upgrade spreads and copies the entire previous evidence object graph at module init (`evidence-2027-001.ts:47-48` → `evidence-2026-365.ts:20-21` → `evidence-2026-364.ts`), a chain that grows one link per day.

**What A+ requires.** Route-level `React.lazy` for `/compliance`, `/drills`, `/about` and the drawer; fixtures as JSON loaded per route or generated at build time; `sourcemap: false`; a bundle budget in CI (e.g. fail if the initial JS exceeds 120 kB gzip); a PDF path that does not ship `html2canvas`; a single-pass Merkle helper.

### Testing and CI — D+

**Evidence.** Two Playwright specs, seven tests: five route-level watermark checks (`tests/e2e/watermark.spec.ts:4-13`), one dashboard/compliance text check (`:15-23`), one p(doom) band check (`pdoom.spec.ts:6-18`). Zero unit tests (no vitest/jest in `webapp/package.json`), zero component tests, zero export tests, zero accessibility tests, zero visual regression. The e2e job runs the Vite **dev** server (`tests/e2e/playwright.config.ts:9`), so the production bundle is never smoke-tested. `watermark.spec.ts:19` pins the exact fixture sentence "78th improving window of the last 79" (after WP-224 updated it from "77th … of the last 78"), so every dossier upgrade requires editing the test. `pdoom.spec.ts:7` resolves `bands.json` through `process.cwd()`, which works only when Playwright is invoked from the repository root. The `e2e` job installs with `npm install` (`gien-trust-gates.yml:68`) while the reproducible-build gate uses `npm ci` (`scripts/reproducible-build.sh:15`). `gien-trust-gates.yml:6` triggers on every push and pull request with no path filter, in a repository with 24 workflows, so a docs-only push downloads Chromium.

**What A+ requires.** Unit tests for `export.ts` (CSV quoting, injection guard, role gating, metadata block), `evidence.ts` (validator, Merkle) and `bands.ts` (threshold edges); Playwright tests for role gating on all three routes, export downloads parsed and asserted, the dialog keyboard contract, the 404 route, and an axe scan; e2e against `vite preview` of the built artefact; path filters on the trust gates; `npm ci` everywhere; a bundle-size budget.

### Deployment and reliability — F

See finding 1. Additionally: no version or build stamp anywhere in the UI (About has none, `index.html` has none), so a screenshot cannot be tied to a commit; no `404.html`; no `robots.txt` or `sitemap.xml` (both 404 live); `vite.config.ts:7` ships source maps; `webapp/README.md:41` calls the output "SSG-friendly static output" when it is a client-rendered SPA with a router and no prerender; no preview deployment per pull request; no smoke test of the deployed artefact. The build itself is reproducible within a run (verified by reading the gate; not re-run here) and the app is static, so once a deploy exists, reliability will be high.

**What A+ requires.** A deploy workflow (Pages or Netlify) that builds `webapp/` on every merge to `main`; `base` and `basename` set correctly for the chosen path; a `404.html` fallback; a post-deploy smoke check on all five routes; a visible version stamp (commit, build time, fixture ID) in the footer and the About page; source maps off; a preview URL on pull requests.

### Documentation — C

`webapp/phase1/` is a genuinely good design pack (evidence model, briefing template, regulatory research pack, JSON Schema, OSCAL crosswalk seed) with a clear success test (`webapp/phase1/README.md:17-19`). `webapp/CHANGELOG.md` is a meticulous 30 kB record. Against that, `webapp/README.md` has become a changelog: 17 WP entries (`:19-35`) and four statements that are no longer true — "17 regimes" (`:16`), "the dossier-324 domain board is rendered" (`:19`), "Supervisor exports contain bands and outcomes only" (`:45`), "the webapp consumes it through src/lib/bands.ts" (`:57`), plus "SSG-friendly" (`:41`). There is no architecture document, no data-flow diagram, no data dictionary for the 13 index names and their semantics, no "how to add a dossier" runbook (the ritual is visible only in the changelog), no ADRs, and no link from `docs/README.md` to the webapp documentation or to this review.

**What A+ requires.** A living `webapp/README.md` (what it is, how to run, how to add a dossier, where each value comes from, the role contract, the honesty contract) with history left to `CHANGELOG.md`; an architecture page; a data dictionary; an ADR for the fixture pipeline; a link from the documentation index.

### Product strategy — C

The corpus is the asset: 13 indices with semantics, 10 domains, 14 regimes, 8 drills, 3 signature schemes, continuity protocols, Omega-GAR, a 27-point series. The app renders roughly 40% of it and adds no synthesis. A regulator-facing dashboard earns its name by answering four questions — what is the state, what changed, what is at risk, who is accountable — and the current app answers only the first, statically, for one day. The strongest strategic move is not more chrome: it is to make the corpus the build input (the direction of draft PR #459), so the daily dossier *is* the release, and then to spend the saved transcription effort on the three questions the app does not yet answer.

**What A+ requires.** A single generated data layer from the sealed dossiers; a "what changed" diff between consecutive windows; at least one real trend; the domain board and Omega-GAR; a non-GREEN demonstration fixture or an explicit "what would turn this AMBER" explanation; an accountable, scheduled fixture-refresh with a visible lag indicator.

---

## UX issues

Ordered by severity.

1. **Nothing is reachable.** The live path serves a blank page (finding 1).
2. **The supervisor is shown content the product says is redacted** — drill notes on screen and in every export format (finding 2).
3. **The register contradicts the dossier** — DRILL-055 "planned" on a page whose sibling says the week is closed; the register stops 17 November (finding 4).
4. **The compliance matrix and the briefing disagree on how many regimes exist** — 18 vs 14, and the matrix omits CRA and eIDAS 2.0 (finding 4).
5. **An all-GREEN wall.** 18 regimes validated/enforced/GREEN, 10 domains GREEN, 13 indices GREEN, 8 drills GREEN. Nothing is distinguishable; no row can be scanned for the exception because there is none, and no non-GREEN state has ever been rendered.
6. **No "what changed".** The only comparison anywhere is the 24 h delta column in the briefing table (`BriefingViewer.tsx:66`) and the arrow-joined series text inside the drawer (`EvidenceDrawer.tsx:71`). The dashboard's headline numbers carry a qualitative phrase ("77th improving window of the last 78") but no number from the previous window.
7. **Provenance noise.** The same ~190-character window string appears under each of the three dashboard cards (`Dashboard.tsx:28`, `:34`, `:40`) and on the mobile capture it is taller than the card's actual value. One line per page plus a "details" affordance would say the same thing.
8. **Role and theme reset on reload, and the role can only be changed on one of five pages** (`App.tsx:14-15`, `BriefingViewer.tsx:27`). No page names the active role except the briefing.
9. **Mobile is broken** — every route is 484 px wide on a 375 px viewport; the theme toggle is clipped (measured, screenshot captured).
10. **Tables are not operable** — no caption, no sort, no filter, no search, no row focus, horizontal scroll without keyboard access at narrow widths.
11. **The drawer is a dead end** — no link to the source dossier, no copy button, no payload download, no proof path; the artifact `path` is plain text (`EvidenceDrawer.tsx:98`).
12. **The Merkle inspector is attached to the wrong dossier** (2026-318) and cannot succeed by construction; a user who presses "Recompute" gets a mismatch banner on a page about 2027-001.
13. **Exports give no feedback** — no success toast, no error message, no `aria-live` region; the only signal is the label briefly gaining an ellipsis (`ExportMenu.tsx:74`).
14. **The PDF is visually broken** — metadata lines overlap the title and each other because `doc.text(..., {maxWidth})` wraps but `y` advances a fixed 12 pt (`export.ts:203-207`); column widths derived from character counts break words mid-token ("validat ed (fixtur e)", "OPA-R ego"); verified by rendering the exported file.
15. **The CSV is not machine-readable** — the metadata block is appended as two-column rows after a nine-column table (`export.ts:128-132`); a parser sees malformed records.
16. **The About page is a changelog** — 484 words, 17 WP IDs, one paragraph, no version, no links, no glossary (`App.tsx:81`).
17. **No 404 and no per-route title** — an unknown URL shows an empty page; every route is titled "GIEN Governance Platform — Supervisory Console".
18. **The dashboard's three cards are not links**; only the CTA row below them navigates.
19. **The educational role does not deliver learning notes** in the drawer, contrary to `App.tsx:84-86`.
20. **The theme has no system-preference default** and no `aria-pressed`; a user on a dark desktop gets the light theme on every load.

---

## Technical bottlenecks

1. **Deployment is absent, not broken** — there is no pipeline to fix a bug in; there is a pipeline to add. `netlify.toml` points at `next-app`; no workflow publishes `webapp/`.
2. **Single eager bundle.** All five routes and all fixtures load on every page (`App.tsx:7-10`); 255.86 kB raw / 79.59 kB gzip on `/about` as on `/`.
3. **PDF chain weight.** 787 kB raw / 246 kB gzip lazy, of which `html2canvas` (201 kB) and `dompurify` (35 kB) are never exercised by this text-only export.
4. **Source maps in production** — 3.7 MB, `vite.config.ts:7`.
5. **Fixture transcription is manual and already error-prone.** 17 commits touched `webapp/` since November; `CHANGELOG.md` records a swapped A-SRI / CGR-I pair that reached `main` (WP-204 entry) and a correction to the 358 archive. Each upgrade means editing 4–6 TypeScript files and 2 test expectations by hand.
6. **The evidence object graph is copied at module init** through a chain that grows by one link per dossier (`evidence-2027-001.ts:47-48`, `evidence-2026-365.ts:20-21`).
7. **Merkle recomputation hashes each leaf twice and sequentially** (`MerkleInspector.tsx:25` then `evidence.ts:97`, loop at `:101-103`), on the main thread, over JSON serialisation whose key order is an implicit contract. The tree shape is not the WORM tree, so the result can never match — the inspector is a demonstration of mismatch.
8. **The validator is hand-written and mirrors the schema** (`evidence.ts:5-63`), so schema changes need two edits and there is no test that they agree. `additionalProperties: false` is enforced for the top level and `current`, but nested `index`, `controls[]`, `artifacts[]`, `verification` allow unexpected keys (compare `evidence.ts:29-61` with `evidence-drawer.schema.json:13,48,62,76`).
9. **No data-layer tests.** Nothing asserts that dossier index values equal evidence payload values, or that a band equals the computed band. A transcription error in one of the 13 indices would render silently.
10. **CI cost and feedback.** 24 workflows run on every push; `gien-trust-gates` has no path filter and its e2e job installs Chromium each time.

---

## Security findings

| # | Finding | Severity | Evidence | Recommendation |
| --- | --- | --- | --- | --- |
| S1 | Role gating is client-side and inconsistent; the UI wording implies access control | Medium (design honesty) | `EvidenceDrawer.tsx:20-21`, `BriefingViewer.tsx:37`, `export.ts:99`, measured exports | State "presentation mode" in UI and README; make gating consistent; never call it unsealing |
| S2 | Supervisor export discloses the full Merkle root that the supervisor UI redacts | Low | `export.ts:81`, `:109` vs `BriefingViewer.tsx:37` | Pick one policy and apply it to UI and all formats |
| S3 | No Content-Security-Policy or referrer policy | Low–Medium | `index.html:3-7` | Add a meta CSP; GitHub Pages cannot set headers, Netlify can |
| S4 | Production source maps published | Low | `vite.config.ts:7`; `dist/assets/*.map` | `sourcemap: false` for production |
| S5 | PDF classification banner omits "FICTIONAL", unlike the on-screen banner | Medium (honesty model) | `export.ts:195` vs `ClassificationBanner.tsx:4` | Add the word to the PDF header and a footer line on every page |
| S6 | PDFs are non-deterministic (local-timezone CreationDate) | Low | `pdfinfo` output: `+0630` | Fixed creation date and UTC; record export time in metadata if wanted |
| S7 | No integrity metadata in exports (no commit, no generated-at, no content hash) | Low–Medium | `export.ts:38-44` | Add commit SHA, fixture ID, root, generated-at (UTC) and a SHA-256 of the file body |
| S8 | Supply chain: e2e job uses `npm install`, not `npm ci` | Low | `gien-trust-gates.yml:68` | Use `npm ci` |
| S9 | No CSP/XSS sinks today; React escaping is relied on implicitly | Info | grep: no `dangerouslySetInnerHTML`/`eval`/`innerHTML` | Keep it that way; add an ESLint rule (`react/no-danger`) |
| S10 | Public "TOP SECRET" banner could mislead a casual reader who lands mid-page | Low | `ClassificationBanner.tsx:4` | Keep the banner but ensure the fictional marker is adjacent on every surface (it is on screen; not in PDF) |

No secrets, tokens or personal data exist in the app or its fixtures. `npm audit --omit=dev` is clean. No outbound requests are made at runtime.

---

## Probing questions

Thirty-nine questions, grouped. Each is meant to have a decision behind it; where a default seems obvious it is stated.

### Purpose and audience

**Q1.** Who is the primary reader in the first sixty seconds — a regulator opening a link, or you checking the daily ritual? The landing page serves neither cleanly: it opens with an executive summary but no "what changed today", and the domain root is a different document entirely.

**Q2.** What decision should the console change? If a supervisor reads all five pages and does nothing differently, what is the app for? (Everything is GREEN and the alert level is EL-1.)

**Q3.** Is this a demonstration of the honesty model or an operational dashboard? The answer decides whether the next work is narrative polish or data and decision features — and they are not the same roadmap.

**Q4.** Which of the five routes is the product? The drills register is the stalest data and the least connected to the rest; should it be folded into the briefing rather than stand as a peer route?

**Q5.** Should the app ever show a non-GREEN value? If the corpus is all GREEN by design, where is the "what would turn this AMBER" explanation that makes the band system legible?

### Data integrity and honesty model

**Q6.** Should `computeBand()` be the only way a band is rendered, with a build-time assertion that every fixture band equals the computed band? Today bands are literals and `lib/bands.ts` is dead code that is not even in the bundle.

**Q7.** Should the evidence drawer's `artifacts[].digest` be a per-index leaf digest rather than the dossier Merkle root? Today `digest == merkle_root == root` for all twelve payloads, so the "index → control → artefact → root" chain ends with the same value three times.

**Q8.** When GIEN-DOSSIER-2027-002 (or any new dossier) is merged, what must happen before the app may still show the previous window — and after how many hours does the lag become a visible banner rather than a silent fact?

**Q9.** Is the drills register part of the sealed dossier or a separately curated register? It ends on 2026-11-17 and calls DRILL-055 "planned" for a week the dossier says is closed; which source wins, and who reconciles them?

**Q10.** Why does the compliance matrix have 18 regimes when the briefing lists 14, and why are CRA and eIDAS 2.0 — both named in the current dossier — missing from the matrix?

**Q11.** Should the dashboard headline values (`TEE 52/52`, `99.5%`) be derived from structured dossier fields rather than string literals? If so, what are the canonical field names in the dossier corpus?

**Q12.** Should the app render the 10-domain board and Omega-GAR (both in the fixture, neither rendered), or should those fields be removed from the fixture type? The README currently claims the domain board is rendered.

**Q13.** Should every number be clickable through to its source line in the dossier Markdown (for example `GIEN_Daily_Dossier_2027-01-01.md`), the way the artifact path is shown today as plain text?

**Q14.** Should "Artefacts sealed 26 / 26" be a real sealed-versus-expected count, or is the tautology acceptable? It currently renders `{n} / {n}` from one field.

**Q15.** Should archived fixtures stay in the runtime bundle (four dossiers and three evidence sets are reachable from the entry graph) or move to JSON loaded on demand?

### Role model and trust boundary

**Q16.** Is the role selector a security boundary or a presentation mode? If it is presentation, will you say so in the UI, given that "unseal as Governance Engineer" implies an access control that does not exist?

**Q17.** Should the role persist (URL parameter or `localStorage`), be switchable from every page, and be named in the header? Today it is only on `/briefing` and resets on reload.

**Q18.** Why does the supervisor see full drill notes on screen and in exports while compliance notes are redacted — which of the two behaviours is the contract?

**Q19.** Should the supervisor export redact the Merkle root, or should the supervisor UI show it? Today the UI truncates to 18 characters and the export prints all 64.

**Q20.** If roles are presentation-only, is a three-way switch the right model at all, or would a single "show technical detail" toggle be more honest and less to test?

### Accessibility and inclusion

**Q21.** Is WCAG 2.2 AA a release gate or an aspiration? There is no accessibility check in CI, and axe currently finds one serious contrast failure and two serious keyboard failures.

**Q22.** Should the evidence drawer implement the APG modal dialog pattern — focus on open, trap, restore, and inert only the background siblings (not the app root the drawer renders inside, or portal the drawer out first)? Today focus stays on the trigger and Tab walks behind the overlay on the first press.

**Q23.** Should the dark theme be kept in its current form if its focus ring computes to `rgb(16, 16, 16)` on `#0f172a`?

**Q24.** Is 375 px a supported viewport? The header overflows to 484 px on all five routes and clips the theme toggle.

**Q25.** Should exported PDFs be tagged and titled (PDF/UA) or is a print-only artefact acceptable? The current file is untagged with no title metadata.

### Engineering and performance

**Q26.** Should the app be code-split by route and load fixtures on demand, given that a single 255.86 kB (79.59 kB gzip) bundle is served on every route including `/about`?

**Q27.** Is a 787 kB raw / 246 kB gzip lazy jsPDF chain acceptable for a text-only table PDF, when `html2canvas` and `dompurify` are never used by this export?

**Q28.** Should production source maps be published? They are 3.7 MB next to 1.0 MB of code.

**Q29.** Should the daily fixture be generated from the dossier Markdown at build time (the direction of draft PR #459) instead of transcribed by hand, given that a swapped A-SRI / CGR-I pair has already reached `main` once?

**Q30.** Should the evidence contract be validated against `webapp/phase1/evidence-drawer.schema.json` with a real JSON Schema validator in CI rather than a hand-mirrored validator that can drift?

**Q31.** Should the Merkle inspector be removed, or rebuilt so that it can actually match? As written it hashes each leaf twice, builds a different tree, compares against an archive's root, and says in prose that a mismatch is expected.

**Q32.** Should the app have an error boundary and a 404 route? An unknown path currently renders an empty `<main>`.

### Testing, CI and release

**Q33.** Should the e2e gate run against the production build (`vite preview`) rather than the dev server, so that base path, hashed assets and minification are actually tested?

**Q34.** Should the e2e assertions stop pinning fixture sentences such as "78th improving window of the last 79", so a dossier upgrade no longer requires editing tests?

**Q35.** Should `gien-trust-gates` be path-filtered to webapp and compliance changes, given that 24 workflows run on every push and the e2e job downloads Chromium for docs-only commits?

**Q36.** Should there be unit tests for the three modules with real logic and zero tests — `export.ts`, `evidence.ts`, `bands.ts` — and an export round-trip test that parses the CSV and the PDF?

**Q37.** Should "the live URL serves current `main`" be a release gate? Today no workflow deploys the webapp, so the gate would fail on every commit until the deploy exists — which is exactly why it should exist.

### Deployment, documentation and strategy

**Q38.** Where should the app live: the domain root (replacing the RAG report), a `/webapp/` subpath (which needs `base`, Router `basename` and a `404.html`), or Netlify (whose config currently builds `next-app`)? And which of the five frontends is canonical — `webapp`, `next-app`, `gien-platform`, `gien-supervisory-brief`, `frontend` — given that all four Vite entry pages are currently served raw and blank?

**Q39.** Should the About page and `webapp/README.md` become living documents (what this is, how to read it, glossary, version, build ID, how to add a dossier), with history left to `CHANGELOG.md`? The README currently contains four statements that are no longer true.

---

## Prioritized roadmap

Impact and effort are relative to a solo owner with automation; "Owner" is a suggestion (Owner = you, Agent = the daily automation, CI = a pipeline change).

### Quick wins — under a day each

| # | Action | Impact | Effort | Owner |
| --- | --- | --- | --- | --- |
| QW1 | Add the `webapp/` deploy with `base` and Router `basename`; prefer a host with SPA rewrites (Netlify or Vercel). GitHub Pages returns HTTP 404 for deep links even with a `404.html` shell, so on Pages use a `404.html` copy of `index.html` (or hash routing) and treat 200 only for the root; smoke-check the built app | Critical | M | Owner + CI |
| QW2 | Make the drills table and drills export honour the supervisor role (`Drills.tsx:12`, `DrillStatusTable.tsx:32`, `export.ts:99`) | High | S | Owner |
| QW3 | Fix the contrast failure (`BriefingViewer.tsx:124`, `:78`) and add global `focus-visible` outlines that work in dark mode | High | S | Owner |
| QW4 | Stop the header overflow at 360–375 px (wrap the nav or collapse it) | High | S | Owner |
| QW5 | Add a 404 route, per-route `document.title`, and a skip link | Medium | S | Owner |
| QW6 | Persist theme and role (`localStorage`, `prefers-color-scheme` default), move the role switcher to the header, name the active role on every page | Medium | S | Owner |
| QW7 | Fix the PDF layout: advance `y` by wrapped line count, size columns by measured text, add page numbers, add "FICTIONAL" to the banner, set title metadata | High | S | Owner |
| QW8 | Make CSV machine-readable: provenance as columns per row, not appended key-value rows | Medium | S | Owner |
| QW9 | Correct the four false README claims and drop "SSG-friendly" | Medium | S | Owner |
| QW10 | Fixture bump to GIEN-DOSSIER-2027-002 is done (WP-224, `44aafa9`); remaining: add a visible "fixture lags corpus" line and a freshness gate so the next dossier cannot lag silently | High | S | Agent |
| QW11 | Add `tabIndex={0}` + `role="region"` + label to the two scrollable table wrappers | Medium | S | Owner |
| QW12 | Replace the three repeated provenance blocks on the dashboard with one page-level line | Medium | S | Owner |

### Structural work

| # | Action | Impact | Effort | Owner |
| --- | --- | --- | --- | --- |
| S1 | Extend the build-time dossier pipeline (PR #459) from dashboard headlines to briefing, evidence, compliance and drills; generate one typed module; delete the hand-transcribed archive imports from the runtime graph | Critical | L | Agent + Owner |
| S2 | Make `bands.json` the runtime source of bands: compute every band, align the key vocabulary with the evidence IDs, assert fixture-vs-computed equality in CI, and render a non-GREEN demonstration | High | M | Owner |
| S3 | Rebuild the evidence model: per-index leaf digest, inclusion proof, real verification; either make the Merkle inspector verify a proof or remove it | High | L | Owner |
| S4 | Implement the dialog and menu patterns properly (focus move, trap, restore, arrow keys, inert background siblings with the drawer portalled outside) and add axe + keyboard tests to CI | High | M | Owner |
| S5 | Route-level code splitting, `sourcemap: false`, a bundle budget, and a lighter PDF path | Medium | M | Owner |
| S6 | Export provenance v2: dossier ID, root, commit, generated-at UTC, content hash, deterministic PDF | Medium | M | Owner |
| S7 | Rebuild the compliance matrix as data: filter/search/sort, per-row artefact digest link, "not assessed" and non-GREEN states, and reconcile it with the dossier's regime list | High | L | Owner |
| S8 | Rebuild the drills register from the corpus with real outcomes (PASS / CONTAINED / FAIL), a timeline and no duplicate IDs | High | M | Owner |
| S9 | Add vitest units for `export.ts`, `evidence.ts`, `bands.ts`; Playwright for role gating, exports, keyboard, 404, axe; run e2e against the built artefact; path-filter the trust gates | High | M | Owner + CI |
| S10 | Information architecture: "what changed" strip, trend charts using the existing Sparkline, the 10-domain board, Omega-GAR, an evidence-linked "why this band" panel | High | L | Owner |
| S11 | Documentation: rewrite `webapp/README.md` as a living document, add an architecture page, a data dictionary and an ADR for the fixture pipeline; link from `docs/README.md` | Medium | M | Owner |
| S12 | Release hygiene: version stamp in the footer and About (commit, build time, fixture ID), preview URL per pull request, post-deploy smoke test | Medium | M | CI |

### Sequencing

1. **Week 1:** QW1 (deploy), QW2 (role leak), QW3–QW4 (accessibility regressions), and the remaining QW10 freshness gate. These make the product reachable and honest.
2. **Week 2:** QW5–QW9, QW11–QW12 (the remaining quick wins), then S4 and S9 (accessibility patterns and tests) so the fixes stay fixed.
3. **Weeks 3–5:** S1 and S2 (generated data and computed bands). These remove the largest class of defects — hand transcription — and make every later feature cheap.
4. **Weeks 6–9:** S3, S7, S8 (evidence model, compliance matrix, drills register), then S5–S6 (performance and export provenance).
5. **Weeks 10+:** S10 (decision features) and S11–S12 (docs and release hygiene), with the accessibility and data tests already guarding them.

---

## Definition of done for "A+"

A+ is not "more features". It is the point at which a sceptical regulator, a governance engineer and a student can each open the same URL and get a correct, accessible, current, and honestly labelled answer without asking you a question. Concretely, all of the following must be true at once.

### Reachability

- `https://onefinestarstuff.github.io/webapp/` (or the chosen canonical URL) serves the production build of current `main` within one hour of merge.
- All five routes load directly by URL (deep link), including a refresh on `/briefing`, and an unknown path shows a real 404 page inside the app.
- The footer and About page show the commit SHA, build time and fixture ID; a screenshot can be traced to a build.
- A post-deploy check fetches all five routes and fails the pipeline if any does not return the app shell or does not contain the classification banner. On a host with SPA rewrites each route must return HTTP 200; on GitHub Pages the deep links return 404 by design, so the check accepts the `404.html` shell only there.

### Data and honesty

- The dashboard, briefing, evidence, compliance and drills views all render from one generated data module derived from the latest sealed dossier; no value is transcribed by hand.
- Every band is computed from `bands.json` at render time and a CI test fails if any fixture band differs from the computed band.
- The fixture lag is visible: if the latest dossier in the repository is newer than the rendered fixture, the page says so, with the window date.
- The compliance matrix and the briefing agree on the regime list; every conformance claim links an artefact digest; a non-GREEN row and a non-GREEN index are both demonstrable (even if only in a labelled demonstration fixture).
- The evidence drawer shows a distinct, per-index artefact digest and a verification result that can actually be true; the Merkle inspector either verifies a proof or is gone.
- No tautologies: "sealed / expected" is a real pair; "all GREEN" is computed, not typed into a heading.

### Role contract

- One sentence in the UI and README states that roles are presentation-only.
- The same gating rule applies on screen and in PDF, CSV and JSON for all three roles; a test asserts it for each route and each format.
- The role is switchable from any page, persisted in the URL, and named in the header.

### Accessibility

- Zero axe-core violations (WCAG 2.2 A + AA tags) on all five routes at 1280×900 and 375×812, including with the evidence drawer open and the export menu open, enforced in CI.
- A keyboard-only Playwright test opens the drawer, tabs without escaping it, closes it with Escape, returns focus to the trigger, and operates the export menu.
- Focus is visible in both themes; the 375 px layout has no horizontal overflow; the page has a skip link; each route has its own title and moves focus to its heading.
- Exported PDFs carry title, language and author metadata and the fictional marker on every page.

### Performance

- Initial JS ≤ 120 kB gzip, with `/compliance`, `/drills`, `/about` and the drawer lazily loaded; a bundle-size budget in CI.
- No source maps in the deployed build.
- The PDF path does not ship `html2canvas`; the PDF renders correctly (no overlapping text, no broken words) and is checked by a test that extracts its text.

### Testing and CI

- Unit tests cover `export.ts` (quoting, injection guard, role gating, metadata), `evidence.ts` (validator, Merkle) and `bands.ts` (threshold edges).
- Playwright covers: all five routes' banner and disclaimer; role gating in UI and exports; export downloads parsed and asserted; the dialog and menu keyboard contracts; the 404 route; the current fixture provenance.
- E2E runs against the production build, not the dev server; no test pins a fixture sentence; `npm ci` everywhere; trust gates are path-filtered.

### Documentation

- `webapp/README.md` explains what the app is, how to run it, how to add a dossier, where each value comes from, the role contract and the honesty contract — with history in `CHANGELOG.md`.
- An architecture page and a data dictionary (13 indices with semantics and thresholds) exist; an ADR records the fixture pipeline decision; `docs/README.md` links the review and the webapp docs.

### Product

- The dashboard answers "what changed since the previous window" in one strip, and each headline number links to its evidence drawer.
- At least one trend chart uses the series already in the evidence payloads (S_sys, G-SRI and p(doom) carry daily-close series; TEE density and zkML health have none and need a sourced series before they can be charted).
- The 10-domain board and Omega-GAR are rendered (or removed from the fixture type — not left as dead data).
- The About page explains the console in under 200 words and links the glossary, constitution, changelog and source repository.

---

## Open questions already put to the owner — and the default I would take

These six were sent earlier and are unanswered. Each has a default the code could adopt today without further input; answering changes the roadmap, not the review.

| Open question | Default I would adopt | Where it lands |
| --- | --- | --- |
| Which app is canonical? | `webapp` — it is the only one with a trust-gate suite, an evidence contract and a design pack; archive or redirect the others | Q38, S12, finding 1 |
| Should the 2027-002 daily dossier become the live fixture automatically? | Yes — generate at build time from the latest sealed dossier, with a visible lag indicator and a freshness gate (PR #459 is the right direction). The 2027-002 bump itself landed as WP-224 (`44aafa9`, PR #460); automation and the lag gate remain | Q8, Q29, S1 |
| Is role gating a real access boundary or presentation mode? | Presentation mode, stated in the UI; one gating rule applied consistently on screen and in every export | Q16–Q20, finding 2 |
| Is WCAG 2.2 AA a hard gate? | Yes — axe in CI, zero violations, keyboard tests; it is cheap now and expensive later | Q21–Q25, S4 |
| Should exports embed dossier ID / Merkle root / timestamp? | Yes — dossier ID, root, commit, generated-at UTC and a content hash; deterministic PDF | Q7, S6 |
| Should "live link always serves current `main`" be a release gate? | Yes — after the deploy exists; until then the gate is red by definition, which is the honest state | Q37, QW1, S12 |

---

## Other frontends in the repository — brief note

`next-app/`, `gien-platform/`, `gien-supervisory-brief/` and `frontend/` are secondary and were not reviewed in depth. They are two different kinds of project. `next-app/` is a Next.js App Router application (`next build` / `next start`, `next-app/app/`), has no `index.html`, and is the one `netlify.toml` builds; its `/next-app/` 404 on GitHub Pages says nothing about whether it would work when deployed properly, so it is not one of the blank Vite shells. The other three are Vite shells: each ships an `index.html` that loads `/src/main.tsx` and none is built or deployed, so on GitHub Pages each is served as a blank page (`gien-supervisory-brief/` returns 200 with a 502-byte shell, `gien-platform/` 200 with 409 bytes, `frontend/` the same). `frontend/` also carries a Dockerfile and an nginx config, suggesting a deployment path that exists on paper only. Consolidating on `webapp` and redirecting the rest would remove four competing "current apps"; if `next-app` is meant to be the product instead, say so, because the canonical-app recommendation assumes `webapp`.

---

## How this review was produced

- **Commit:** `316f525` on `main` (`docs(reports): add GIEN-EU-PQC-RSI-2027-01-02-DAILY…`). Working tree clean before the review; the only changes are this document and a link from `docs/README.md`.
- **Build:** `npm run build` in `webapp/` (Node v24.22.1, npm 11.19.1, Vite 5.4.21). Succeeded; sizes in the performance table. `tsc` clean.
- **Runtime checks:** built app served with `vite preview`; Playwright 1.49.1 (Chromium 131 headless) drove the app at 1280×900 and 375×812; axe-core 4.10.2 injected with tags `wcag2a`, `wcag2aa`, `wcag21a`, `wcag21aa`, `wcag22a`, `wcag22aa`, `best-practice`; re-run at `44aafa9` with the same tag set, results unchanged.
- **Interaction checks:** drawer opened by keyboard (focus recorded before, during and after eight Tab presses and Escape); export menu opened by keyboard; theme toggled and reloaded; role switched and reloaded; unknown route visited.
- **Export checks:** compliance and drills CSV, JSON and PDF generated as Supervisor and saved; CSV and JSON read directly; PDF inspected with `pdfinfo` and `pdftotext` and rendered to an image.
- **Live probes:** HTTP status, size and first bytes of the GitHub Pages URLs listed in finding 1, on 2 January 2027.
- **Not verified here:** branch protection and required checks on GitHub (not accessible from this environment); the Netlify build (no Netlify credentials); screen-reader behaviour with NVDA or VoiceOver (no such runtime available); the contents of the open draft PR #459 beyond its description; Lighthouse scores (not run).

---

## Appendix A — measured numbers

| Measurement | Value |
| --- | --- |
| Initial JS, production | 255.86 kB raw, 79.59 kB gzip |
| Initial CSS | 15.14 kB raw, 3.45 kB gzip |
| Total transferred on `/` and `/briefing` | 271,446 bytes (3 requests) |
| Lazy PDF chunks | 787.70 kB raw, 246.43 kB gzip across four files |
| Source maps emitted | ~3,700 kB |
| Routes with a single shared document title | 5 of 5 |
| axe violations, 1280×900 | 1 serious (contrast, `/briefing`), 1 moderate (region, all routes) |
| axe violations, 375×812 | 2 serious (contrast, scrollable region ×2), 1 moderate |
| Horizontal overflow at 375 px | 484 px on all five routes (nav 434 px, toggle clipped) |
| Drawer focus on open | stays on the trigger (`BUTTON:Open drawer`), not in the dialog |
| Drawer Tab escape | yes, on the first Tab |
| Export menu focus on open | stays on the trigger button, not in the menu |
| Theme after reload | reset to light (`darkBefore: true → darkAfter: false`) |
| Role after reload | reset to Supervisor / Regulator |
| Unknown route `/does-not-exist` | empty `<main>`, no 404 text |
| Supervisor drills CSV | contains full notes; meta says "bands and outcomes only" |
| Supervisor compliance CSV | contains the full 64-hex Merkle root |
| Exported PDF (compliance, supervisor) | 1 page, 23,820 bytes, `Tagged: no`, banner omits "FICTIONAL" |
| Live `/webapp/` | 200, 335 bytes, raw `index.html`, blank in a browser |
| Live `/webapp/briefing` | 404 |
| Live `/webapp/assets/` | 404 |
| Live `/robots.txt`, `/sitemap.xml` | 404 |
| `npm audit --omit=dev` | 0 vulnerabilities |
| Commits touching `webapp/` | 17 at `316f525`; 18 at `44aafa9` |
| About page paragraph | 484 words, 3,960 characters, 17 WP IDs |

## Appendix B — file map of the reviewed app

| Path | Lines | Role |
| --- | --- | --- |
| `webapp/src/App.tsx` | 94 | Shell, nav, routes, About page, theme and role state |
| `webapp/src/pages/Dashboard.tsx` | 69 | Three headline cards, CTA row, educational note |
| `webapp/src/pages/BriefingViewer.tsx` | 129 | Sealed archive, telemetry table, drills, regimes, drawer wiring |
| `webapp/src/pages/Compliance.tsx` | 16 | Matrix page plus export menu |
| `webapp/src/pages/Drills.tsx` | 15 | Register page plus export menu |
| `webapp/src/components/EvidenceDrawer.tsx` | 124 | Modal evidence drawer |
| `webapp/src/components/ExportMenu.tsx` | 101 | Export dropdown |
| `webapp/src/components/MerkleInspector.tsx` | 70 | In-browser SHA-384 recomputation (pinned to dossier-318) |
| `webapp/src/components/ComplianceMatrixTable.tsx` | 45 | 18-regime table |
| `webapp/src/components/DrillStatusTable.tsx` | 39 | 8-row register |
| `webapp/src/components/RoleSelector.tsx` | 32 | Three-way role switch |
| `webapp/src/components/BandBadge.tsx` | 15 | GREEN / AMBER / RED badge |
| `webapp/src/components/ClassificationBanner.tsx` | 7 | Top banner |
| `webapp/src/components/Footer.tsx` | 10 | Disclaimer |
| `webapp/src/components/ThemeToggle.tsx` | 15 | Light/dark toggle |
| `webapp/src/components/Sparkline.tsx` | 31 | Accessible sparkline (unused) |
| `webapp/src/lib/evidence.ts` | 108 | Validator, SHA-384, Merkle helper |
| `webapp/src/lib/export.ts` | 258 | CSV, JSON, PDF builders |
| `webapp/src/lib/bands.ts` | 31 | Threshold helper (unused) |
| `webapp/src/lib/random.ts` | 23 | Crypto randomness helper (unused) |
| `webapp/src/data/dossier-2027-002.ts` | 85 | Current sealed fixture (GIEN-DOSSIER-2027-002) plus headlines and provenance, added by WP-224 |
| `webapp/src/data/evidence-2027-002.ts` | 72 | 12 evidence payloads for 2027-002, derived from the 2027-001 set |
| `webapp/src/data/dossier-2027-001.ts` | 87 | Previous sealed fixture, retained as archive |
| `webapp/src/data/evidence-2027-001.ts` | 61 | 12 evidence payloads derived from the 2026-365 set, archive |
| `webapp/src/data/regimes.ts` | 48 | 18 regime rows |
| `webapp/src/data/drills.ts` | 33 | 8 drill rows (latest 2026-11-17) |
| `webapp/src/data/bands.json` | 66 | Shared thresholds (not in the runtime bundle) |
| `webapp/src/types/gien.ts` | 86 | Types and evidence contract |
| `webapp/phase1/` | 5 files | Evidence model, briefing template, research pack, JSON Schema, OSCAL seed |
| `tests/e2e/watermark.spec.ts` | 23 | Banner, disclaimer and fixture-text checks |
| `tests/e2e/pdoom.spec.ts` | 18 | p(doom) band check against `bands.json` |
| `.github/workflows/gien-trust-gates.yml` | 118 | Determinism, crosswalk, OSCAL diff, reproducible build, e2e, release gate |

---

*Fictional governance simulation. GIEN, Omni-Sentinel and all indices, drills, filings, signatures and Merkle roots referenced in this review are simulated artefacts and do not describe real systems. This review is an engineering assessment of a demonstration application; it is not a legal opinion, certification or conformity assessment.*
