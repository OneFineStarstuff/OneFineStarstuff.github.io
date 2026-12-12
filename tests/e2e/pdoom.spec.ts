import { expect, test } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

/** A3 (WP-114): compare the rendered ensemble percentage to the shared simulated threshold. */
test('rendered p(doom) sits inside its bands.json GREEN threshold', async ({ page }) => {
  const bands = JSON.parse(readFileSync(resolve(process.cwd(), 'webapp/src/data/bands.json'), 'utf-8'));
  const greenBelow: number = bands.lowerIsBetter.p_doom_pct.greenBelow;
  expect(Number.isFinite(greenBelow), 'bands.json must define a numeric greenBelow threshold').toBe(true);
  await page.goto('/briefing');
  const row = page.getByRole('row').filter({ has: page.getByRole('cell', { name: 'Ensemble p(doom)', exact: true }) });
  await expect(row).toBeVisible();
  const value = (await row.getByRole('cell').nth(1).innerText()).trim();
  expect(value, 'p(doom) renders as a percentage').toMatch(/^\d+(?:\.\d+)?%$/);
  expect(Number.parseFloat(value), 'p(doom) within GREEN band').toBeLessThan(greenBelow);
});
