import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: '.',
  timeout: 30000,
  use: { baseURL: 'http://127.0.0.1:5173' },
  webServer: {
    // Playwright runs this from the config directory (tests/e2e).
    command: 'cd ../../webapp && npx vite --host 127.0.0.1 --port 5173 --strictPort',
    url: 'http://127.0.0.1:5173',
    reuseExistingServer: !process.env.CI,
    timeout: 120000
  }
});
