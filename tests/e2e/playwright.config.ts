import { defineConfig } from '@playwright/test';
import { resolve } from 'node:path';

// The repository root is CommonJS (no root package.json "type": "module").
// Use __dirname rather than import.meta.url so Playwright can load this TS config.
const configDirectory = __dirname;

export default defineConfig({
  testDir: configDirectory,
  timeout: 30_000,
  use: {
    baseURL: 'http://127.0.0.1:5173'
  },
  webServer: {
    command: 'npm run dev -- --host 127.0.0.1 --port 5173 --strictPort',
    cwd: resolve(configDirectory, '../../webapp'),
    url: 'http://127.0.0.1:5173',
    reuseExistingServer: !process.env.CI,
    timeout: 120_000
  }
});
