import { expect, test } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';

/** p(doom) renders inside the GREEN threshold defined in the shared bands file. */
test('rendered p(doom) sits inside its bands.json GREEN threshold', async ({ page }) => {
  const here = dirname(fileURLToPath(import.meta.url));
  const bands = JSON.parse(
    readFileSync(resolve(here, '../../webapp/src/data/bands.json'), 'utf8'),
  );
  const greenBelow = bands.lowerIsBetter.p_doom_pct.greenBelow as number;
  expect(typeof greenBelow, 'p_doom_pct.greenBelow must be numeric').toBe('number');

  await page.goto('/briefing');
  const panel = page.getByText(/p\s*\(\s*doom\s*\)/i).first();
  await expect(panel).toBeVisible();
  const body = await page.locator('body').innerText();
  const match = body.match(/p\(doom\)[^0-9]*([0-9]+(?:\.[0-9]+)?)\s*%/i);
  expect(match, 'p(doom) renders as a percentage').toBeTruthy();
  expect(Number(match![1]), 'p(doom) within GREEN band').toBeLessThanOrEqual(greenBelow);
});
