import { expect, test } from '@playwright/test';

/** A2 (WP-114): classification banner + fictional-simulation footer on EVERY view. */
const routes = ['/', '/briefing', '/compliance', '/drills', '/about'];

test.describe('watermark invariants', () => {
  for (const route of routes) {
    test('route ' + route + ' carries the classification banner and disclaimer', async ({ page }) => {
      await page.goto(route);
      await expect(page.getByText('TOP SECRET // SUPERVISORY EYES ONLY')).toBeVisible();
      await expect(page.getByText(/fictional/i).first()).toBeVisible();
    });
  }

test('dashboard states fixture provenance and the live compliance regime count', async ({ page }) => {
  await page.goto('/');
  await expect(page.getByText(/SIMULATED FIXTURE - NOT LIVE TELEMETRY/).first()).toBeVisible();
  await expect(page.getByText(/Source: GIEN_Daily_Dossier_2027-01-01\.md/).first()).toBeVisible();
  await expect(page.getByText(/77th improving window of the last 78/).first()).toBeVisible();
  await page.goto('/compliance');
  await expect(page.getByText(/Compliance Matrix — 18 regimes/)).toBeVisible();
  await expect(page.getByText(/validated \(fixture\)/).first()).toBeVisible();
});
});
