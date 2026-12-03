import { expect, test } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

/** A3 (WP-114): p(doom) renders inside its GREEN band on the Daily Brief. */
test('rendered p(doom) sits inside its bands.json GREEN threshold', async ({ page }) => {
  const bands = JSON.parse(
    readFileSync(resolve(process.cwd(), 'webapp/src/data/bands.json'), 'utf8')
  );
  const greenBelow: unknown = bands.lowerIsBetter?.p_doom_pct?.greenBelow;

  expect(
    typeof greenBelow,
    'bands.json must define a numeric greenBelow threshold for p(doom)'
  ).toBe('number');

  await page.goto('/briefing');
  const row = page.getByRole('row').filter({ hasText: /Ensemble p\(doom\)/i });
  await expect(row).toHaveCount(1);

  const renderedValue = (await row.locator('td').nth(1).innerText()).trim();
  const match = renderedValue.match(/^([0-9]+(?:\.[0-9]+)?)\s*%$/);
  expect(match, 'p(doom) renders as a percentage in the Daily Brief').toBeTruthy();

  const value = Number(match![1]);
  expect(value, 'p(doom) must be non-negative').toBeGreaterThanOrEqual(0);
  expect(value, 'p(doom) must stay within the GREEN band').toBeLessThanOrEqual(
    greenBelow as number
  );
});
