import { test, expect } from '@playwright/test';
import { expectFurtherReading } from './reading-check';

for (const width of [1280, 380, 320]) {
  test(`reading is visible and survives dashboard updates at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await page.goto('./');
    await expectFurtherReading(page);
    const scope = page.locator('#us-federal-scope');
    await scope.selectOption({ index: 1 });
    await expectFurtherReading(page);
    await page.locator('#further-reading').scrollIntoViewIfNeeded();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  });
}
