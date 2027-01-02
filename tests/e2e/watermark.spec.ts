import { expect, test } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

/** A2 (WP-114): classification banner + fictional-simulation footer on EVERY view. */
const routes = ['/', '/briefing', '/compliance', '/drills', '/about'];

// Dashboard provenance expectations derive from the generated dossier data (single source of truth),
// not from hard-coded dossier IDs or values, so the invariant survives corpus upgrades.
const latest = JSON.parse(
  readFileSync(resolve(process.cwd(), 'webapp/src/data/generated/latest.json'), 'utf-8'),
);
const escapeRegExp = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

test.describe('watermark invariants', () => {
  for (const route of routes) {
    test('route ' + route + ' carries the classification banner and disclaimer', async ({ page }) => {
      await page.goto(route);
      await expect(page.getByText('TOP SECRET // SUPERVISORY EYES ONLY')).toBeVisible();
      await expect(page.getByText(/fictional/i).first()).toBeVisible();
    });
  }

test('dashboard states generated dossier provenance and the live compliance regime count', async ({ page }) => {
  await page.goto('/');
  await expect(page.getByText(/SIMULATED FIXTURE - NOT LIVE TELEMETRY/).first()).toBeVisible();
  await expect(
    page.getByText(new RegExp('Source: ' + escapeRegExp(latest.source))).first(),
  ).toBeVisible();
  await expect(
    page.getByText(new RegExp(escapeRegExp(latest.headlines.systemicRisk.label))).first(),
  ).toBeVisible();
  await page.goto('/compliance');
  await expect(page.getByText(/Compliance Matrix — 18 regimes/)).toBeVisible();
  await expect(page.getByText(/validated \(fixture\)/).first()).toBeVisible();
});
});
