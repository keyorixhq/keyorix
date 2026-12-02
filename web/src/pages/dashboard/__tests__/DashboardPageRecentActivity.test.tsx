import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, waitFor, within } from '../../../test/test-utils';
import { DashboardPage } from '../DashboardPage';
import { apiClient } from '../../../services/client';

// #4184: the scheduler's admin_job.* heartbeats (actor system) are no longer in
// GET /dashboard/activity, so the first screen's Recent Activity lists what people did.
// The real useDashboardActivity query shape runs through the real dashboardApi here;
// only the HTTP client answers (like the server, without the heartbeats) and the other
// dashboard hooks are stubbed, as in DashboardPage.test.tsx.

vi.mock('react-router', async () => {
    const actual = await vi.importActual<typeof import('react-router')>('react-router');
    return { ...actual, useNavigate: () => vi.fn() };
});
vi.mock('../../../store/authStore', () => ({
    useAuthStore: () => ({ user: { displayName: 'Alice Admin', username: 'alice' } }),
}));
vi.mock('../../../features/auth/useCan', async () => {
    const { ALL_CAN: can } = await import('../../../test/can');
    return { useCan: () => ({ ...can }) };
});
vi.mock('../../../features/dashboard', async (importOriginal) => {
    const actual = await importOriginal<typeof import('../../../features/dashboard')>();
    const { useQuery } = await import('@tanstack/react-query');
    const { dashboardApi } = await import('../../../services/dashboard');
    return {
        ...actual,
        useDashboardStats: () => ({
            data: {
                totalSecrets: 120,
                activeUsers: 8,
                auditEvents30d: 340,
                auditLogins30d: 50,
                auditSecretReads30d: 200,
                inactiveUsers: 2,
                failedAuthAttempts24h: 3,
                sharedSecrets: 5,
                expiringSecrets: [],
            },
            error: null,
        }),
        useDashboardActivity: (params?: { page?: number; pageSize?: number; type?: string }) =>
            useQuery({
                queryKey: ['test-dashboard-activity', params],
                queryFn: () => dashboardApi.getActivity(params),
            }),
        useSystemInfo: () => ({ data: { features: {}, security: {} } }),
        useSystemMetrics: () => ({ data: { uptime: '1h', database: { connections_active: 5 } } }),
        useAnomalyAlerts: () => ({ data: { data: { alerts: [] } } }),
        useAcknowledgeAnomaly: () => ({ mutate: vi.fn() }),
    };
});

const item = (id: number, actor: string, type: string, secretName: string) => ({
    id,
    type,
    actor,
    secretName,
    timestamp: '2026-12-01T10:00:00Z',
});

const feed = (items: unknown[]) => ({ data: { data: { items, total: items.length, page: 1, pageSize: 8 } } });

let getSpy: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
    getSpy = vi.spyOn(apiClient, 'get');
});

afterEach(() => {
    getSpy.mockRestore();
});

const activityCalls = () => getSpy.mock.calls.filter(([u]) => u === '/api/v1/dashboard/activity');

describe('DashboardPage Recent Activity without scheduler heartbeats (#4184)', () => {
    it('lists what people did and no admin_job.* heartbeat row', async () => {
        getSpy.mockResolvedValue(
            feed([
                item(3, 'alice', 'created', 'db-pass'),
                item(2, 'bob', 'read', 'api-key'),
                item(1, 'carol', 'login', ''),
            ])
        );
        render(<DashboardPage />);

        expect(await screen.findByText(/created secret "db-pass"/)).toBeInTheDocument();
        expect(screen.getByText('bob')).toBeInTheDocument();
        expect(screen.getByText('carol')).toBeInTheDocument();
        expect(screen.queryByText(/admin.?job/i)).not.toBeInTheDocument();
        expect(screen.queryByText(/anomaly alerts run/i)).not.toBeInTheDocument();
        expect(screen.queryByText('system')).not.toBeInTheDocument();
    });

    it('asks for the first 8 rows and never opts in to the heartbeats', async () => {
        getSpy.mockResolvedValue(feed([item(1, 'alice', 'created', 'db-pass')]));
        render(<DashboardPage />);
        await screen.findByText(/created secret "db-pass"/);

        expect(activityCalls().length).toBeGreaterThan(0);
        for (const [, cfg] of activityCalls()) {
            expect((cfg as { params?: Record<string, unknown> }).params).toMatchObject({ pageSize: 8 });
            expect((cfg as { params?: Record<string, unknown> }).params).not.toHaveProperty('include_system_jobs');
        }
    });

    it('shows at most 8 rows of the page the server returns', async () => {
        getSpy.mockResolvedValue(feed(Array.from({ length: 10 }, (_, i) => item(i + 1, `user${i + 1}`, 'read', 'k'))));
        render(<DashboardPage />);

        expect(await screen.findByText('user1')).toBeInTheDocument();
        expect(screen.getByText('user8')).toBeInTheDocument();
        expect(screen.queryByText('user9')).not.toBeInTheDocument();
    });

    it('a deployment whose only events are heartbeats shows the neutral empty state, not heartbeat rows', async () => {
        getSpy.mockResolvedValue(feed([])); // the server hid every admin_job.* row
        render(<DashboardPage />);

        await waitFor(() => expect(activityCalls().length).toBeGreaterThan(0));
        expect(await screen.findByText(/no recent activity to show/i)).toBeInTheDocument();
        const heading = screen.getByRole('heading', { name: 'Recent Activity' });
        expect(within(heading.closest('div')!.parentElement!).queryByText(/admin.?job/i)).not.toBeInTheDocument();
    });
});
