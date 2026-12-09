# Sentinel / GIEN v2.4 hardening package

This directory contains the Sentinel/GIEN v2.4 simulation console as plain
committed source files. All data is fictional fixture content; the application
measures nothing and actuates nothing.

## Why individual files

The original delivery was a single `source-package.zip.b64` payload. The
GitHub contents integration truncated that payload in transit, so CI decoded an
invalid zip (`unzip` could not find the end-of-central-directory record). Per
the PR remediation note, the bundle is now committed as individual source
files, which cannot be silently truncated. The original archive's SHA-256
(`b2ec10ec…e6fb72`) is therefore obsolete and no longer cited: the source of
record is this directory.

## Layout

- `src/`, `index.html`, `vite.config.ts`, `tsconfig.json`, `tailwind.config.js`,
  `postcss.config.js`, `package.json` — React 18 / TypeScript / Vite app.
- `data/daily_telemetry.json` — simulated fixture mirroring the repository's
  fictional GIEN-DOSSIER-2026-341 (never live telemetry).
- `dossier/daily_24h_dossier_template.json` — fill-in dossier template.
- `oscal/sentinel_v2_4_ssp.json` — minimal illustrative SSP draft (OSCAL 1.2.3
  target, schema validation pending).
- `backend/omni_sentinel_daemon.py` — fixture-backed monitor that reports
  evidence gaps without executing remediation or actuation.
- `backend/tests/`, `tests/` — Python and Node regression coverage.
- `MANIFEST.sha256` — digests of the committed source files, verified in CI.

## Commands

```bash
npm install
npm test
npm run test:python
npm run build
python3 backend/omni_sentinel_daemon.py --once
```

## Simulation boundary

The application is a simulation package. It does not connect to TPM/TEE
hardware, S3 Object Lock, PQC signing, a Merkle DAG, zkML, Kubernetes, RAG
retrieval, Google Workspace, Firebase persistence, or a containment actuator.
Those controls remain explicitly unverified.

Repository CI builds and tests this directory but does not deploy it.
Production promotion remains blocked pending a committed lockfile, OSCAL 1.2.3
schema validation, authenticated evidence storage, genuine PQC verification,
live attestation, and independently tested containment actuators.
