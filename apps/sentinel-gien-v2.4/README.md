# Sentinel / GIEN v2.4 hardening package

This directory contains the corrected Sentinel/GIEN v2.4 source bundle in
`source-package.zip.b64`. Decode it and extract the source before opening the
Vite application:

```bash
base64 --decode source-package.zip.b64 > source-package.zip
unzip -q source-package.zip -d .
cd sentinel-gien-v2.4
npm install
npm test
npm run test:python
npm run build
```

The archive is a self-contained React 18 / TypeScript / Vite app. Its data is a
fictional simulation fixture aligned with GIEN-DOSSIER-2026-341. It deliberately
does not claim live TPM, S3 Object Lock, PQC signature, zkML, Kubernetes, RAG, or
containment integrations.

The repository CI builds and tests the source bundle but does not deploy it.
Production promotion remains blocked pending a committed lockfile, OSCAL 1.2.3
schema validation, authenticated evidence storage, genuine PQC verification,
live attestation, and independently tested containment actuators.

**Source archive SHA-256:** `b2ec10ec8ea807c0e871659eb55f92940f83b96cb5e36c5bd78b57d760e6fb72`.
