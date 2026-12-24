import path from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig, devices } from "@playwright/test";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const RUN = path.resolve(HERE, "e2e/.run");
const PYTHON = process.env.PYTHON ?? "python3";

export default defineConfig({
  testDir: "./e2e",
  globalSetup: "./e2e/global-setup.ts",
  workers: 1,
  fullyParallel: false,
  retries: process.env.CI ? 1 : 0,
  forbidOnly: !!process.env.CI,
  timeout: 60_000,
  expect: { timeout: 10_000 },
  reporter: process.env.CI ? [["list"], ["html", { open: "never" }]] : "list",
  use: { baseURL: "http://127.0.0.1:4173", trace: "retain-on-failure", screenshot: "only-on-failure" },
  projects: [
    { name: "light", use: { ...devices["Desktop Chrome"], colorScheme: "light", viewport: { width: 1280, height: 800 } } },
    { name: "dark", use: { ...devices["Desktop Chrome"], colorScheme: "dark", viewport: { width: 1280, height: 800 } } },
    { name: "mobile-light", use: { ...devices["Desktop Chrome"], colorScheme: "light", viewport: { width: 390, height: 844 }, hasTouch: true } },
    { name: "mobile-dark", use: { ...devices["Desktop Chrome"], colorScheme: "dark", viewport: { width: 390, height: 844 }, hasTouch: true } },
  ],
  webServer: [
    {
      // A throwaway API with its own SQLite database, certificates and seed data. See backend/scripts/e2e_server.py.
      command: `${PYTHON} ../backend/scripts/e2e_server.py`,
      url: "http://127.0.0.1:8765/api/health",
      timeout: 120_000,
      reuseExistingServer: false,
      env: { OPENMFA_E2E_DIR: RUN, OPENMFA_E2E_PORT: "8765" },
    },
    {
      command: "npm run build && npx vite preview --host 127.0.0.1 --port 4173 --strictPort",
      url: "http://127.0.0.1:4173",
      timeout: 180_000,
      reuseExistingServer: false,
      env: { OPENMFA_API_PROXY: "http://127.0.0.1:8765" },
    },
  ],
});
