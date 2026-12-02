import { expect, test } from '@playwright/test';

test('scans built-in broken target fixture and renders Critical issues on scorecard', async ({ page }) => {
  await page.goto('/');

  await expect(
    page.getByRole('heading', { name: /Know what is ready/i })
  ).toBeVisible();

  await page.getByRole('button', { name: /Try Sample Broken Site/i }).click();

  await expect(page).toHaveURL(/\/reports\/[a-zA-Z0-9_-]+/);

  await expect(
    page.getByRole('button', { name: /Copy Markdown Bug Report/i })
  ).toBeVisible({ timeout: 30000 });

  await expect(page.getByText(/Grade [A-F]/)).toBeVisible();
  await expect(page.getByText(/BLOCKED/i).first()).toBeVisible();
  await expect(page.getByRole('heading', { name: /Verification Ledger/i })).toBeVisible();
  await expect(page.getByText(/schema v1\.0\.0/i)).toBeVisible();
  await expect(page.getByText(/web\/runtime-console/i)).toBeVisible();
  await expect(page.getByText(/Critical/i).first()).toBeVisible();

  // Filter to Critical issues and expand the first finding
  await page.getByRole('button', { name: 'Critical', exact: true }).click();
  const firstIssue = page.locator('h3').first();
  await expect(firstIssue).toBeVisible();
  await firstIssue.click();
  await expect(page.getByText('How to Fix').first()).toBeVisible();
});

test('runs Business Audit from web UI and refuses READY on unvalidated pitch', async ({ page }) => {
  await page.goto('/');

  await page.getByRole('button', { name: 'Business', exact: true }).click();
  await page.getByRole('button', { name: /Load Unvalidated Pitch/i }).click();
  await page.getByRole('button', { name: /Run Business Audit/i }).click();

  await expect(page).toHaveURL(/\/reports\/[a-zA-Z0-9_-]+/);
  await expect(page.getByRole('heading', { name: /Verification Ledger/i })).toBeVisible({ timeout: 15000 });
  await expect(page.getByText('Business Audit')).toBeVisible();
  await expect(page.getByText(/UNVERIFIED/i).first()).toBeVisible();
  await expect(page.getByText('biz/unit-economics')).toBeVisible();
});

test('runs Automation Audit from web UI and blocks unsafe wildcard manifest', async ({ page }) => {
  await page.goto('/');

  await page.getByRole('button', { name: 'Automation', exact: true }).click();
  await page.getByRole('button', { name: /Load Unsafe Wildcard Agent/i }).click();
  await page.getByRole('button', { name: /Run Automation Audit/i }).click();

  await expect(page).toHaveURL(/\/reports\/[a-zA-Z0-9_-]+/);
  await expect(page.getByRole('heading', { name: /Verification Ledger/i })).toBeVisible({ timeout: 15000 });
  await expect(page.getByText(/BLOCKED/i).first()).toBeVisible();
  await expect(page.getByText('auto/permission-boundaries')).toBeVisible();
});

