import { expect, test } from '@playwright/test';

for (const width of [1440, 390]) {
  test(`public routes render without crashes or overflow at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 844 });
    const errors: string[] = [];
    page.on('pageerror', err => errors.push(err.message));
    for (const route of ['/', '/pricing', '/agents', '/projects', '/account', '/privacy', '/terms']) {
      await page.goto(route);
      await expect(page.locator('main')).toBeVisible();
      await expect(page.locator('footer')).toBeVisible();
      await page.evaluate(() => document.fonts.ready);
      expect(await page.locator('main').innerText()).not.toBe('');
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1), route).toBe(true);
      await page.screenshot({ path: `output/playwright/${route.slice(1) || 'home'}-${width}.png`, animations: 'disabled' });
    }
    expect(errors).toEqual([]);
  });
}
