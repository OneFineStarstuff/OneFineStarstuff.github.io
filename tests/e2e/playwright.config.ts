import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: '.',
  timeout: 30000,
  use: { baseURL: 'http://localhost:5173' },
  webServer: {
    command: 'npm --prefix webapp run dev -- --port 5173 --strictPort',
    cwd: process.cwd(),
    url: 'http://localhost:5173',
    reuseExistingServer: true
  }
});
