import { expect, test } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

/** A3 (WP-114): p(doom) renders inside its GREEN band from bands.json, never hardcoded here. */
test('rendered p(doom) sits inside its bands.json GREEN threshold', async ({ page }) => {
  const bands = JSON.parse(readFileSync(resolve(process.cwd(), 'webapp/src/data/bands.json'), 'utf-8'));
  const greenBelow: number = bands.lowerIsBetter.p_doom_pct.greenBelow;
  expect(greenBelow, 'bands.json must define a greenBelow threshold for p_doom_pct').toBeTruthy();
  await page.goto('/briefing');
  const panel = page.getByText(/p\(doom\)/i).first();
  await expect(panel).toBeVisible();
  const body = await page.locator('body').innerText();
  const matched = body.match(/p\(doom\)[^0-9]*([0-9]+(?:\.[0-9]+)?)\s*%/i);
  expect(matched, 'p(doom) renders as a percentage').toBeTruthy();
  const shown = Number(matched?.[1]);
  expect(shown, 'p(doom) within GREEN band').toBeLessThanOrEqual(greenBelow);
});
