import React from 'react';
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { describe, it, expect, beforeEach, vi } from 'vitest';
import App from '../App';
import { useAuth } from '../features/auth';

vi.mock('../features/auth', () => ({ useAuth: vi.fn() }));

// ── Page stubs ────────────────────────────────────────────────────────────────
// Each lazy page is replaced with a minimal stub so React.lazy resolves
// immediately and Suspense never blocks. The stubs' text labels are what
// the tests assert on.

vi.mock('../pages/auth/LoginPage', () => ({ LoginPage: () => <div>Login Page</div> }));
vi.mock('../pages/auth/SetupPage', () => ({ SetupPage: () => <div>Setup Page</div> }));
vi.mock('../pages/auth/SSOCompletePage', () => ({ SSOCompletePage: () => <div>SSO Complete</div> }));
vi.mock('../pages/dashboard/DashboardPage', () => ({ DashboardPage: () => <div>Dashboard Page</div> }));
vi.mock('../pages/secrets/SecretsListPage', () => ({ SecretsListPage: () => <div>Secrets Page</div> }));
vi.mock('../pages/secrets/DynamicSecretsPage', () => ({ default: () => <div>Dynamic Secrets</div> }));
vi.mock('../pages/secrets/RotationPoliciesPage', () => ({
    RotationPoliciesPage: () => <div>Rotation Policies</div>,
}));
vi.mock('../pages/secrets/SecretExpiryPage', () => ({ SecretExpiryPage: () => <div>Secret Expiry</div> }));
vi.mock('../pages/secrets/SecretsHealthPage', () => ({ SecretsHealthPage: () => <div>Secrets Health</div> }));
vi.mock('../pages/secrets/UsageAnalyticsPage', () => ({
    UsageAnalyticsPage: () => <div>Usage Analytics</div>,
}));
vi.mock('../pages/projects/ProjectsListPage', () => ({ ProjectsListPage: () => <div>Projects Page</div> }));
vi.mock('../pages/projects/ProjectDetailPage', () => ({ ProjectDetailPage: () => <div>Project Detail</div> }));
vi.mock('../pages/audit/AuditLogPage', () => ({ AuditLogPage: () => <div>Audit Log</div> }));
vi.mock('../pages/sharing', () => ({ SharingManagementPage: () => <div>Sharing Page</div> }));
vi.mock('../pages/profile', () => ({ ProfilePage: () => <div>Profile Page</div> }));
vi.mock('../pages/admin/AdminPage', () => ({ AdminPage: () => <div>Admin Page</div> }));
vi.mock('../pages/billing/BillingPage', () => ({ BillingPage: () => <div>Billing Page</div> }));
vi.mock('../pages/admin/UserDetailPage', () => ({ UserDetailPage: () => <div>User Detail</div> }));
vi.mock('../pages/admin/RolesPoliciesPage', () => ({ RolesPoliciesPage: () => <div>Roles Policies</div> }));
vi.mock('../pages/admin/GroupsPage', () => ({ GroupsPage: () => <div>Groups Page</div> }));
vi.mock('../pages/admin/MachineIdentitiesPage', () => ({
    MachineIdentitiesPage: () => <div>Machine Identities</div>,
}));
vi.mock('../pages/admin/NotificationChannelsPage', () => ({
    NotificationChannelsPage: () => <div>Notification Channels</div>,
}));
vi.mock('../pages/settings/AppearancePage', () => ({ AppearancePage: () => <div>Appearance</div> }));
vi.mock('../pages/settings/SystemHealthPage', () => ({ SystemHealthPage: () => <div>System Health</div> }));
vi.mock('../pages/settings/AuthenticationPage', () => ({ AuthenticationPage: () => <div>Authentication</div> }));
vi.mock('../pages/settings/EncryptionPage', () => ({ EncryptionPage: () => <div>Encryption & Keys</div> }));
vi.mock('../pages/settings/LicensePage', () => ({ LicensePage: () => <div>License Page</div> }));
vi.mock('../pages/compliance/CompliancePage', () => ({ CompliancePage: () => <div>Compliance</div> }));
vi.mock('../pages/integrations/KeyorixConnectPage', () => ({
    KeyorixConnectPage: () => <div>Keyorix Connect</div>,
}));
vi.mock('../pages/integrations/SdksPage', () => ({ SdksPage: () => <div>SDKs & CLI</div> }));
vi.mock('../pages/integrations/McpPage', () => ({ McpPage: () => <div>MCP Page</div> }));
vi.mock('../pages/integrations/KubernetesPage', () => ({ KubernetesPage: () => <div>Kubernetes Page</div> }));

// ── Layout: real guards + stub Layout ────────────────────────────────────────
// The route guards (ProtectedRoute, PublicRoute, AdminRoute, RequirePasswordChange)
// are kept real so App tests verify that the right guard wraps each route.
// Layout is replaced to avoid rendering Header / Sidebar and their transitive deps.
vi.mock('../components/layout', async (importOriginal) => {
    const actual = await importOriginal<typeof import('../components/layout')>();
    return {
        ...actual,
        Layout: ({ children }: { children: React.ReactNode }) => <>{children}</>,
    };
});

// ── UI: stub shell components with side effects / complex deps ────────────────
vi.mock('../components/ui', () => ({
    SessionTimeoutWarning: () => null,
    AbsoluteSessionExpiryWarning: () => null,
    Spinner: () => <div />,
    ErrorBoundary: ({ children }: { children: React.ReactNode }) => <>{children}</>,
    RouteErrorBoundary: ({ children }: { children: React.ReactNode }) => <>{children}</>,
}));

// ── Auth helpers ──────────────────────────────────────────────────────────────

const mockUseAuth = vi.mocked(useAuth);

type AuthOverrides = {
    isAuthenticated?: boolean;
    isLoading?: boolean;
    hasCheckedAuth?: boolean;
    user?: { role?: string; passwordChangeRequired?: boolean; permissions?: string[] } | null;
};

function setAuth({
    isAuthenticated = false,
    isLoading = false,
    hasCheckedAuth = true,
    user = null,
}: AuthOverrides = {}) {
    mockUseAuth.mockReturnValue({
        user,
        isAuthenticated,
        isLoading,
        hasCheckedAuth,
        hasPermission: (p: string) => (user?.permissions ?? []).includes(p),
    } as unknown as ReturnType<typeof useAuth>);
}

const renderAt = (path: string) =>
    render(
        <MemoryRouter initialEntries={[path]}>
            <App />
        </MemoryRouter>
    );

// ── Tests ─────────────────────────────────────────────────────────────────────

describe('App', () => {
    beforeEach(() => {
        mockUseAuth.mockReset();
    });

    describe('auth bootstrap', () => {
        it('shows the route-guard loading indicator while the auth check is in flight', () => {
            setAuth({ isLoading: true, hasCheckedAuth: false });
            renderAt('/dashboard');
            // ProtectedRoute renders its own spinner synchronously — no Suspense involved.
            expect(screen.getByText('Loading...')).toBeInTheDocument();
        });
    });

    describe('public routes', () => {
        it.each([
            ['/login', 'Login Page'],
            ['/auth/setup/abc-token', 'Setup Page'],
            ['/auth/sso/complete', 'SSO Complete'],
        ])('renders %s without auth', async (path, expectedText) => {
            setAuth();
            renderAt(path);
            expect(await screen.findByText(expectedText)).toBeInTheDocument();
        });

        it('redirects an already-authenticated visitor from /login to the dashboard', async () => {
            setAuth({ isAuthenticated: true, user: { role: 'user' } });
            renderAt('/login');
            expect(await screen.findByText('Dashboard Page')).toBeInTheDocument();
        });
    });

    describe('protected routes', () => {
        it('redirects unauthenticated users to /login', async () => {
            setAuth();
            renderAt('/dashboard');
            expect(await screen.findByText('Login Page')).toBeInTheDocument();
        });

        it.each([
            ['/dashboard', 'Dashboard Page'],
            ['/secrets', 'Secrets Page'],
            ['/secrets/dynamic', 'Dynamic Secrets'],
            ['/profile', 'Profile Page'],
            ['/audit', 'Audit Log'],
            ['/integrations/sdks', 'SDKs & CLI'],
            ['/integrations/mcp', 'MCP Page'],
            ['/integrations/kubernetes', 'Kubernetes Page'],
            ['/secrets/rotation', 'Rotation Policies'],
            ['/secrets/expiry', 'Secret Expiry'],
            ['/secrets/health', 'Secrets Health'],
            ['/secrets/usage', 'Usage Analytics'],
            ['/projects', 'Projects Page'],
            ['/projects/42', 'Project Detail'],
            ['/sharing', 'Sharing Page'],
            ['/settings/appearance', 'Appearance'],
            ['/compliance', 'Compliance'],
            ['/integrations/connect', 'Keyorix Connect'],
        ])('renders %s for an authenticated user', async (path, expectedText) => {
            setAuth({ isAuthenticated: true, user: { role: 'user' } });
            renderAt(path);
            expect(await screen.findByText(expectedText)).toBeInTheDocument();
        });
    });

    describe('admin routes', () => {
        it.each([
            ['admin', 'Admin Page'],
            ['system_admin', 'Admin Page'],
        ])('/admin renders %s -> %s', async (role, expectedText) => {
            setAuth({ isAuthenticated: true, user: { role } });
            renderAt('/admin');
            expect(await screen.findByText(expectedText)).toBeInTheDocument();
        });

        it('/admin explains the area to a plain user instead of redirecting', async () => {
            setAuth({ isAuthenticated: true, user: { role: 'user' } });
            renderAt('/admin');
            expect(await screen.findByRole('heading', { name: 'Access Control' })).toBeInTheDocument();
        });

        it.each([
            ['/admin/users', 'Admin Page'],
            ['/admin/billing', 'Billing Page'],
            ['/admin/roles', 'Roles Policies'],
            ['/admin/groups', 'Groups Page'],
            ['/admin/notification-channels', 'Notification Channels'],
            ['/settings/health', 'System Health'],
            ['/settings/auth', 'Authentication'],
            ['/settings/encryption', 'Encryption & Keys'],
            ['/settings/license', 'License Page'],
            ['/admin/users/42', 'User Detail'],
            // Legacy URLs: must redirect to Machine Identities, not 404 or dead-end.
            ['/admin/service-accounts', 'Machine Identities'],
            ['/admin/api-tokens', 'Machine Identities'],
            ['/admin/machine-identities', 'Machine Identities'],
        ])('renders %s for an admin', async (path, expectedText) => {
            setAuth({ isAuthenticated: true, user: { role: 'admin' } });
            renderAt(path);
            expect(await screen.findByText(expectedText)).toBeInTheDocument();
        });

        it.each([
            ['/admin/groups', 'Access Control'],
            ['/admin/users/42', 'Access Control'],
            ['/admin/machine-identities', 'Access Control'],
            ['/admin/notification-channels', 'Integrations'],
            ['/settings/health', 'Settings'],
            ['/settings/auth', 'Settings'],
            ['/settings/encryption', 'Settings'],
            ['/settings/license', 'Settings'],
        ])('shows a non-admin the "ask your administrator" page for %s', async (path, area) => {
            setAuth({ isAuthenticated: true, user: { role: 'user' } });
            renderAt(path);
            expect(await screen.findByRole('heading', { name: area })).toBeInTheDocument();
            expect(screen.getByText(/ask your administrator/i)).toBeInTheDocument();
            expect(screen.queryByText('Dashboard Page')).not.toBeInTheDocument();
        });

        it.each(['/admin/billing', '/admin/service-accounts', '/admin/api-tokens'])(
            'still redirects a non-admin to the dashboard from %s',
            async (path) => {
                setAuth({ isAuthenticated: true, user: { role: 'user' } });
                renderAt(path);
                expect(await screen.findByText('Dashboard Page')).toBeInTheDocument();
            }
        );
    });

    describe('RequirePasswordChange gate', () => {
        it('redirects a user with passwordChangeRequired to /profile', async () => {
            setAuth({ isAuthenticated: true, user: { role: 'user', passwordChangeRequired: true } });
            renderAt('/dashboard');
            expect(await screen.findByText('Profile Page')).toBeInTheDocument();
        });

        it('lets a user with passwordChangeRequired stay on /profile', async () => {
            setAuth({ isAuthenticated: true, user: { role: 'user', passwordChangeRequired: true } });
            renderAt('/profile');
            expect(await screen.findByText('Profile Page')).toBeInTheDocument();
        });

        it('does not redirect a user without the flag', async () => {
            setAuth({ isAuthenticated: true, user: { role: 'user', passwordChangeRequired: false } });
            renderAt('/dashboard');
            expect(await screen.findByText('Dashboard Page')).toBeInTheDocument();
        });
    });

    describe('root and catch-all', () => {
        it('redirects / to /dashboard for an authenticated user', async () => {
            setAuth({ isAuthenticated: true, user: { role: 'user' } });
            renderAt('/');
            expect(await screen.findByText('Dashboard Page')).toBeInTheDocument();
        });

        it('redirects / to /login for an unauthenticated user', async () => {
            setAuth();
            renderAt('/');
            expect(await screen.findByText('Login Page')).toBeInTheDocument();
        });

        // The authenticated `/*` layout route out-ranks a top-level `*` (equal splat
        // score, declared first), so the not-found page must live INSIDE its nested
        // <Routes> — otherwise an unknown URL renders an empty Layout.
        it('renders the not-found page for an unknown URL when authenticated', async () => {
            setAuth({ isAuthenticated: true, user: { role: 'user' } });
            renderAt('/definitely-not-a-route');
            expect(await screen.findByText('Page not found')).toBeInTheDocument();
        });

        // D10: the roadmap page was removed from the product UI.
        it('renders the not-found page for /roadmap when authenticated', async () => {
            setAuth({ isAuthenticated: true, user: { role: 'user' } });
            renderAt('/roadmap');
            expect(await screen.findByText('Page not found')).toBeInTheDocument();
        });

        it('renders the not-found page for an unknown nested URL when authenticated', async () => {
            setAuth({ isAuthenticated: true, user: { role: 'user' } });
            renderAt('/secrets/no-such-tab/deeper');
            expect(await screen.findByText('Page not found')).toBeInTheDocument();
        });

        it('sends an unauthenticated visitor on an unknown URL to /login', async () => {
            setAuth();
            renderAt('/definitely-not-a-route');
            expect(await screen.findByText('Login Page')).toBeInTheDocument();
        });
    });
});
