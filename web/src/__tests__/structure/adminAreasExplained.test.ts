import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

// Every Access Control, Settings and Integrations admin route must pass `explain` to
// AdminRoute, so a signed-in non-admin sees the "ask your administrator" page rather than a
// silent redirect. Billing is deliberately not in this list (separate decision).
const app = readFileSync(resolve(__dirname, '../../App.tsx'), 'utf8');

const explained = [
    'AdminPage',
    'UserDetailPage',
    'RolesPoliciesPage',
    'GroupsPage',
    'MachineIdentitiesPage',
    'NotificationChannelsPage',
    'SystemHealthPage',
    'AuthenticationPage',
    'EncryptionPage',
    'LicensePage',
];

describe('admin areas are explained, not hidden', () => {
    it.each(explained)('%s is wrapped in AdminRoute with explain', (page) => {
        expect(app).toMatch(new RegExp(`<AdminRoute explain=\\{ADMIN_AREAS\\.\\w+\\}>\\s+<${page} />`));
        expect(app).not.toMatch(new RegExp(`<AdminRoute>\\s+<${page} />`));
    });

    it('leaves Billing on the plain redirecting guard', () => {
        expect(app).toMatch(/<AdminRoute>\s+<BillingPage \/>/);
    });
});
