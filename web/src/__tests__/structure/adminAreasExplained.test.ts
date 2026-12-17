import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

// Every Access Control, Settings and Integrations admin route must pass `explain` to
// AdminRoute, so a signed-in non-admin sees the "ask your administrator" page rather than a
// silent redirect. Billing is deliberately not in this list (separate decision).
const app = readFileSync(resolve(__dirname, '../../App.tsx'), 'utf8');

// page component -> the guard App.tsx wraps it in: the ADMIN_AREAS key, or null for the plain
// redirecting `<AdminRoute>`. Built with one static pattern (no RegExp built from data).
const guardOf = new Map<string, string | null>();
for (const m of app.matchAll(/<AdminRoute(?: explain=\{ADMIN_AREAS\.(\w+)\})?>\s+<(\w+) \/>/g)) {
    guardOf.set(m[2], m[1] ?? null);
}

// Page -> the area its explanation must describe.
const expectedArea: Record<string, string> = {
    AdminPage: 'accessControl',
    UserDetailPage: 'accessControl',
    RolesPoliciesPage: 'accessControl',
    GroupsPage: 'accessControl',
    MachineIdentitiesPage: 'accessControl',
    NotificationChannelsPage: 'integrations',
    SystemHealthPage: 'settings',
    AuthenticationPage: 'settings',
    EncryptionPage: 'settings',
    LicensePage: 'settings',
};

describe('admin areas are explained, not hidden', () => {
    it.each(Object.entries(expectedArea))('%s is wrapped in AdminRoute with the %s explanation', (page, area) => {
        expect(guardOf.get(page)).toBe(area);
    });

    it('leaves Billing on the plain redirecting guard', () => {
        expect(guardOf.has('BillingPage')).toBe(true);
        expect(guardOf.get('BillingPage')).toBeNull();
    });
});
