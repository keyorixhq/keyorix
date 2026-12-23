import type { NotAvailableProps } from './NotAvailable';

// What a signed-in non-admin reads when they open an administrator area from the menu.
// Plain descriptions only: no server settings, no values, nothing the user may not read.
export const ADMIN_AREAS = {
    accessControl: {
        area: 'Access Control',
        purpose: 'Administrators use this area to manage users, groups, roles and machine identities.',
    },
    settings: {
        area: 'Settings',
        purpose:
            'Administrators use this area to review how sign-in, encryption, the licence and system health are set up on this server.',
    },
    integrations: {
        area: 'Integrations',
        purpose: 'Administrators use this area to set up where Keyorix sends notifications.',
    },
} satisfies Record<string, NotAvailableProps>;
