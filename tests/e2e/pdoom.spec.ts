import { expect, test } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

/** A3 (WP-114): p(doom) renders inside its GREEN band from the shared bands.json source. */
test('rendered p(doom) sits inside its bands.json GREEN threshold', async ({ page }) => {
  const here = dirname(fileURLToPath(import.meta.url));
  const bands = JSON.parse(
    readFileSync(resolve(here, '../../webapp/src/data/bands.json'), 'utf8')
  );
  const greenBelow: unknown = bands.lowerIsBetter?.p_doom_pct?.greenBelow;

  expect(
    typeof greenBelow,
    'bands.json must define a numeric greenBelow threshold for p(doom)'
  ).toBe('number');

  await page.goto('/');
  const panel = page.getByText(/p\s*\(\s*doom\s*\)/i).first();
  await expect(panel).toBeVisible();

  const body = await page.locator('body').innerText();
  const match = body.match(/p\s*\(\s*doom\s*\)[^0-9]{0,80}([0-9]+(?:\.[0-9]+)?)\s*%/i);
  expect(match, 'p(doom) renders as a percentage').toBeTruthy();
  expect(Number(match![1]), 'p(doom) must stay within the GREEN band').toBeLessThanOrEqual(
    greenBelow as number
  );
});
