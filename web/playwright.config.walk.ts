// playwright.config.walk.ts — DEMO-UI-WALK: the demo presenter's UI path, walked in a real browser
// against a real server seeded by scripts/demo/seed-demo.sh (scripts/demo/native-up.sh).
//
// Not part of any CI profile. The server is started and seeded first (native-up.sh), then:
//   KEYORIX_WALK_STATE_ENV=<repo>/.demo-native/state.env \
//     pnpm exec playwright test --config=playwright.config.walk.ts
// The spec reads the demo logins and TOTP keys from that state.env (0600); nothing secret is
// kept in this file. KEYORIX_E2E_BACKEND_URL defaults to the native demo's URL.
//
// Traces: 'retain-on-failure' records the typed admin password and TOTP code in
// test-results/**/trace.zip (gitignored). Fine for the throwaway native demo password; against a
// hosted demo (seeded with KEYORIX_DEMO_ADMIN_PASSWORD_FILE) run with
// `--trace=off` and delete test-results/ afterwards.
import { defineConfig, devices } from '@playwright/test';

const backendURL = process.env.KEYORIX_E2E_BACKEND_URL || 'http://127.0.0.1:18490';
const webPort = process.env.KEYORIX_E2E_WEB_PORT || '18191';

export default defineConfig({
    testDir: './e2e/walk',
    fullyParallel: false,
    forbidOnly: !!process.env.CI,
    retries: 0,
    workers: 1,
    reporter: [['list']],
    use: {
        baseURL: `http://localhost:${webPort}`,
        trace: 'retain-on-failure',
        screenshot: 'only-on-failure',
    },
    projects: [
        {
            name: 'chromium',
            use: {
                ...devices['Desktop Chrome'],
                // KEYORIX_WALK_CHROMIUM: a browser binary already on the machine, for when the
                // build this Playwright version wants is not installed.
                ...(process.env.KEYORIX_WALK_CHROMIUM
                    ? { launchOptions: { executablePath: process.env.KEYORIX_WALK_CHROMIUM } }
                    : {}),
            },
        },
    ],
    webServer: {
        command: `pnpm dev --port ${webPort} --strictPort`,
        url: `http://localhost:${webPort}`,
        reuseExistingServer: false,
        timeout: 60_000,
        env: {
            KEYORIX_DEV_PROXY_TARGET: backendURL,
            VITE_API_BASE_URL: backendURL,
        },
    },
});
