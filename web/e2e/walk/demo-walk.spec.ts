// web/e2e/walk/demo-walk.spec.ts — the demo presenter's UI path, one test per click step, each with
// one assertion on what the audience sees. Runs against a real server seeded by
// scripts/demo/seed-demo.sh (see playwright.config.walk.ts). Steps share one page and run in order:
// a failing step stops the walk, like a failing step on stage.
import { test, expect, Page } from '@playwright/test';
import { createHmac } from 'node:crypto';
import { readFileSync } from 'node:fs';

// The demo's logins and TOTP keys: scripts/demo/seed-demo.sh writes them to state.env (0600).
function readState(): Record<string, string> {
    const path = process.env.KEYORIX_WALK_STATE_ENV;
    if (!path)
        throw new Error('KEYORIX_WALK_STATE_ENV is not set: point it at the demo state.env (.demo-native/state.env)');
    const out: Record<string, string> = {};
    for (const line of readFileSync(path, 'utf8').split('\n')) {
        const m = /^([A-Z_]+)='(.*)'$/.exec(line);
        if (m) out[m[1] as string] = m[2] as string;
    }
    // A seed run with KEYORIX_DEMO_ADMIN_PASSWORD_FILE records the file, not the password.
    if (out.DEMO_ADMIN_PASSWORD === undefined && out.DEMO_ADMIN_PASSWORD_FILE)
        out.DEMO_ADMIN_PASSWORD = readFileSync(out.DEMO_ADMIN_PASSWORD_FILE, 'utf8').replace(/\r?\n$/, '');
    for (const key of ['DEMO_ADMIN_PASSWORD', 'DEMO_ADMIN_TOTP'])
        if (!out[key]) throw new Error(`${key} is missing from ${path} (re-run scripts/demo/seed-demo.sh)`);
    return out;
}

// RFC 6238 (HMAC-SHA1, 30 s, 6 digits), same arithmetic as web/e2e/real/helpers.ts; that module
// refuses to load without the real-suite environment, so the walk keeps its own copy.
function totpCode(base32Secret: string, atSeconds = Date.now() / 1000): string {
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    let bits = '';
    for (const ch of base32Secret.toUpperCase().replace(/=+$/, ''))
        bits += alphabet.indexOf(ch).toString(2).padStart(5, '0');
    const bytes: number[] = [];
    for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
    const counter = Buffer.alloc(8);
    counter.writeBigUInt64BE(BigInt(Math.floor(atSeconds / 30)));
    const hmac = createHmac('sha1', Buffer.from(bytes)).update(counter).digest();
    const off = (hmac[hmac.length - 1] as number) & 0x0f;
    const bin =
        (((hmac[off] as number) & 0x7f) << 24) |
        (((hmac[off + 1] as number) & 0xff) << 16) |
        (((hmac[off + 2] as number) & 0xff) << 8) |
        ((hmac[off + 3] as number) & 0xff);
    return (bin % 1_000_000).toString().padStart(6, '0');
}

const state = readState();

test.describe.configure({ mode: 'serial' });

test.describe('demo UI walk', () => {
    let page: Page;

    test.beforeAll(async ({ browser }) => {
        page = await (await browser.newContext()).newPage();
    });
    test.afterAll(async () => {
        await page.context().close();
    });

    test('1a. login page offers the sign-in form', async () => {
        await page.goto('/login');
        await expect(page.getByTestId('login-button')).toBeVisible();
    });

    test('1b. password sign-in asks for the second factor', async () => {
        await page.getByTestId('username-input').fill('admin');
        await page.getByTestId('password-input').fill(state.DEMO_ADMIN_PASSWORD as string);
        await page.getByTestId('login-button').click();
        await expect(page.getByTestId('mfa-code-input')).toBeVisible();
    });

    test('1c. the authenticator code lands on the dashboard', async () => {
        test.setTimeout(90_000); // room for one wait for the next TOTP window (below)
        const submit = async () => {
            await page.getByTestId('mfa-code-input').fill(totpCode(state.DEMO_ADMIN_TOTP as string));
            await page.getByTestId('mfa-verify-button').click();
        };
        await submit();
        // The server accepts each TOTP code once per 30 s window (a second login with the same
        // code is a 401), so a walk started within 30 s of another login (the seed's own, or the
        // previous walk) is refused. Wait for the next window and enter that window's code once.
        const landed = await page.waitForURL(/\/dashboard$/, { timeout: 5_000 }).then(
            () => true,
            () => false
        );
        if (!landed) {
            await page.waitForTimeout(30_000 - (Date.now() % 30_000) + 1_000);
            await submit();
        }
        await expect(page).toHaveURL(/\/dashboard$/, { timeout: 15_000 });
    });

    // The Recent Activity card; "View all" is scoped to it because the Security Alerts card has its own.
    const recentActivity = () =>
        page
            .getByRole('heading', { name: 'Recent Activity' })
            .locator('xpath=ancestor::div[contains(@class,"rounded-xl")][1]');

    test('2. dashboard Recent Activity lists events with a named actor', async () => {
        const section = recentActivity();
        // Only a real ActivityRow renders p.text-sm > span.font-semibold (the actor). The empty state
        // ("No activity yet" / "No recent activity to show.") is a bare p.text-sm, so an empty or
        // still-loading list cannot satisfy this.
        await expect(section.locator('p.text-sm > span.font-semibold').first()).toHaveText(/\S/, {
            timeout: 15_000,
        });
        // Nothing renders a raw placeholder.
        await expect(section).not.toContainText(/undefined|null|\[object/);
    });

    test('3a. "View all" opens the audit log', async () => {
        await recentActivity()
            .getByRole('button', { name: /View all/ })
            .click();
        await expect(page.getByRole('heading', { name: 'Audit Log' })).toBeVisible();
    });

    test('3b. the Machine filter shows only the machine identity', async () => {
        await page.getByRole('button', { name: 'Machine', exact: true }).click();
        const rows = page.locator('tbody tr');
        await expect(rows.first()).toBeVisible({ timeout: 15_000 });
        await expect(rows.filter({ hasNotText: 'ci-app' })).toHaveCount(0);
    });

    test('3c. typing the machine identity in the actor filter keeps its rows', async () => {
        await page.getByRole('button', { name: 'All', exact: true }).click();
        await page.getByPlaceholder('Filter by actor…').fill('ci-app');
        const rows = page.locator('tbody tr');
        await expect(rows.first()).toBeVisible({ timeout: 15_000 });
        await expect(rows.filter({ hasNotText: 'ci-app' })).toHaveCount(0);
    });

    test('4. Compliance tiles show the verified audit chain', async () => {
        await page.goto('/compliance');
        // The label is always rendered; the verdict is the tile value just before it (auditChainValue():
        // Yes / No / Not yet proven). Only "Yes" is a verified chain.
        const label = page.getByText('Audit chain verified (A.5.28)', { exact: true });
        await expect(label.locator('xpath=preceding-sibling::div[1]')).toHaveText('Yes', { timeout: 15_000 });
    });
});
