import React from 'react';
import { render, screen } from '@testing-library/react';
import { MemoryRouter, Routes, Route } from 'react-router';
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { AdminRoute } from '../AdminRoute';
import { useAuth } from '../../../features/auth';

vi.mock('../../../features/auth', () => ({
    useAuth: vi.fn(),
}));

const mockUseAuth = vi.mocked(useAuth);

type AuthOverrides = {
    isAuthenticated?: boolean;
    isLoading?: boolean;
    hasCheckedAuth?: boolean;
    user?: { role?: string; permissions?: string[] } | null;
};

function setAuth(overrides: AuthOverrides = {}) {
    const permissions = overrides.user?.permissions ?? [];
    mockUseAuth.mockReturnValue({
        user: overrides.user ?? null,
        isAuthenticated: overrides.isAuthenticated ?? false,
        isLoading: overrides.isLoading ?? false,
        hasCheckedAuth: overrides.hasCheckedAuth ?? true,
        hasPermission: (permission: string) => permissions.includes(permission),
    } as unknown as ReturnType<typeof useAuth>);
}

function renderGuard(ui: React.ReactNode) {
    return render(
        <MemoryRouter initialEntries={['/admin']}>
            <Routes>
                <Route path="/admin" element={ui} />
                <Route path="/login" element={<div>Login Page</div>} />
                <Route path="/dashboard" element={<div>Dashboard Page</div>} />
            </Routes>
        </MemoryRouter>
    );
}

describe('AdminRoute', () => {
    beforeEach(() => {
        mockUseAuth.mockReset();
    });

    it('redirects unauthenticated users to the login page', () => {
        setAuth({ isAuthenticated: false });
        renderGuard(<AdminRoute>admin panel</AdminRoute>);
        expect(screen.getByText('Login Page')).toBeInTheDocument();
        expect(screen.queryByText('admin panel')).not.toBeInTheDocument();
    });

    it('redirects authenticated non-admin users to the dashboard', () => {
        setAuth({ isAuthenticated: true, user: { role: 'user' } });
        renderGuard(<AdminRoute>admin panel</AdminRoute>);
        expect(screen.getByText('Dashboard Page')).toBeInTheDocument();
        expect(screen.queryByText('admin panel')).not.toBeInTheDocument();
    });

    it('renders children for an authenticated admin', () => {
        setAuth({ isAuthenticated: true, user: { role: 'admin' } });
        renderGuard(<AdminRoute>admin panel</AdminRoute>);
        expect(screen.getByText('admin panel')).toBeInTheDocument();
    });

    it('still enforces extra permission requirements for an admin', () => {
        setAuth({ isAuthenticated: true, user: { role: 'admin', permissions: [] } });
        renderGuard(<AdminRoute requiredPermissions={['rbac:manage']}>admin panel</AdminRoute>);
        expect(screen.getByText('Dashboard Page')).toBeInTheDocument();
        expect(screen.queryByText('admin panel')).not.toBeInTheDocument();
    });

    describe('with explain (menu areas shown to everyone)', () => {
        const explain = { area: 'Access Control', purpose: 'Administrators manage users here.' };

        it('shows a non-admin the area, its purpose and whom to ask, without the admin content', () => {
            setAuth({ isAuthenticated: true, user: { role: 'user' } });
            renderGuard(<AdminRoute explain={explain}>admin panel</AdminRoute>);
            expect(screen.getByRole('heading', { name: 'Access Control' })).toBeInTheDocument();
            expect(screen.getByText('Administrators manage users here.')).toBeInTheDocument();
            expect(screen.getByText(/ask your administrator/i)).toBeInTheDocument();
            expect(screen.queryByText('admin panel')).not.toBeInTheDocument();
            expect(screen.queryByText('Dashboard Page')).not.toBeInTheDocument();
        });

        it('still sends an unauthenticated visitor to the login page', () => {
            setAuth({ isAuthenticated: false });
            renderGuard(<AdminRoute explain={explain}>admin panel</AdminRoute>);
            expect(screen.getByText('Login Page')).toBeInTheDocument();
        });

        it('renders the content for an admin and not the explanation', () => {
            setAuth({ isAuthenticated: true, user: { role: 'admin' } });
            renderGuard(<AdminRoute explain={explain}>admin panel</AdminRoute>);
            expect(screen.getByText('admin panel')).toBeInTheDocument();
            expect(screen.queryByTestId('not-available')).not.toBeInTheDocument();
        });
    });
});
