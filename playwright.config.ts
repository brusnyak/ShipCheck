import { defineConfig } from '@playwright/test';
import { resolveChromiumExecutablePath } from './backend/src/scanner/browserResolver.ts';

const executablePath = resolveChromiumExecutablePath();
const port = Number(process.env.SHIPCHECK_E2E_PORT) || 4179;
const baseURL = `http://127.0.0.1:${port}`;

export default defineConfig({
  testDir: './tests/e2e',
  outputDir: './output/playwright/test-results',
  timeout: 60000,
  retries: process.env.CI ? 1 : 0,
  use: {
    baseURL,
    headless: true,
    launchOptions: {
      ...(executablePath ? { executablePath } : {}),
      args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage'],
    },
  },
  webServer: {
    command: `PORT=${port} ALLOW_LOCAL_SCANS=true ENABLE_DEMO_FIXTURE=true ${process.env.SHIPCHECK_E2E_PRODUCTION === 'true' ? 'npm run start' : 'npm run dev'}`,
    url: `${baseURL}/api/health`,
    reuseExistingServer: false,
    timeout: 60000,
  },
});
