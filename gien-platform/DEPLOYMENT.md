# GIEN Platform — Netlify Deployment Contract

## Canonical target

The canonical demonstrator frontend is `gien-platform/` (React 18, TypeScript, Vite, HashRouter). The Netlify build configuration therefore uses:

- Base directory: `gien-platform`
- Build command: `npm install --no-fund --no-audit && npm run build`
- Publish directory: `dist`
- Node.js: 20

Vite copies files from `gien-platform/public/` into `dist/`. The public directory carries the site's response headers and SPA fallback so they remain present after the base-directory migration.

## Local verification

Run from `gien-platform/`:

```sh
npm install --no-fund --no-audit
npm run build
```

The successful build must produce `gien-platform/dist/index.html`, `gien-platform/dist/_headers`, and `gien-platform/dist/_redirects`.

## Release controls

This repository change does not itself deploy or publish the app. Before merging the migration:

1. Confirm the Netlify project's package-directory setting is empty or targets `gien-platform`; this setting is managed in the Netlify UI and was not available through the read-only project lookup used during this change.
2. Run a Deploy Preview and verify that its commit SHA matches the reviewed branch.
3. Inspect response headers on the preview and verify the app shell, static assets, route refresh behavior, and browser console.
4. Only after preview approval should the configuration be merged to `main` and a production deployment be considered.

The Netlify account previously skipped a preview because its build usage was exceeded. A skipped preview is not a build result and does not count as deployment validation.

## Boundaries

- This is a static frontend demonstrator, not a live supervisory backend.
- OIDC is an architectural direction, not a configured identity provider.
- Data-source selection remains `NOT_SELECTED`; telemetry and evidence fixtures remain explicitly simulated.
- Internal report labels are descriptive metadata, not access control.
