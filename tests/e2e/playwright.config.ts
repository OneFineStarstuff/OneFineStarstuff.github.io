import { defineConfig } from '@playwright/test';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const configDirectory = dirname(fileURLToPath(import.meta.url));
const webappDirectory = resolve(configDirectory, '../../webapp');

export default defineConfig({
  testDir: '.',
  timeout: 30000,
  use: { baseURL: 'http://localhost:5173' },
  webServer: {
    command: 'npm run dev -- --port 5173 --strictPort',
    cwd: webappDirectory,
    url: 'http://localhost:5173',
    reuseExistingServer: false,
    timeout: 120000,
  },
});
