import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '../../../test/test-utils';
import { AuditLogPage } from '../AuditLogPage';

// #4807: the server hides the scheduler's admin_job.* heartbeat rows from GET /audit/logs
// unless include_system_jobs=true. The real feed hook runs here; only the HTTP client is
// faked, and it answers like the server: heartbeats only when the parameter is true.

const apiGet = vi.fn();

vi.mock('../../../services/client', () => ({
    apiClient: { get: (...args: any[]) => apiGet(...args) },
    apiErrorMessage: (_e: unknown, fallback: string) => fallback,
}));
vi.mock('../../../features/dashboard', () => ({
    useAnomalyAlerts: () => ({ data: { data: { alerts: [] } }, isLoading: false }),
    useAcknowledgeAnomaly: () => ({ mutate: vi.fn() }),
}));
vi.mock('../../../features/admin', () => ({
    useRoles: () => ({ data: [] }),
    useGroups: () => ({ data: { groups: [], total: 0 } }),
}));

const row = (id: number, actor: string, actor_type: string, event_type: string) => ({
    id,
    event_type,
    actor,
    actor_type,
    description: `row ${id}`,
    timestamp: '2026-11-12T10:00:00Z',
});

const humanRow = row(2, 'alice', 'user', 'secret.read');
const heartbeat = row(1, 'system', 'system', 'admin_job.anomaly_alerts_run');

function serverAnswer(url: string, params: Record<string, unknown> = {}) {
    if (url === '/api/v1/audit/logs') {
        const logs = params.include_system_jobs === true ? [humanRow, heartbeat] : [humanRow];
        return { data: { data: { logs, total: logs.length, total_exact: true, next_cursor: null } } };
    }
    return { data: { data: { users: [] } } };
}

const logCalls = () =>
    apiGet.mock.calls.filter(([u]) => u === '/api/v1/audit/logs').map(([, cfg]) => cfg?.params ?? {});

beforeEach(() => {
    vi.clearAllMocks();
    apiGet.mockImplementation(async (url: string, cfg?: { params?: Record<string, unknown> }) =>
        serverAnswer(url, cfg?.params)
    );
    window.history.pushState({}, '', '/');
});

describe('AuditLogPage "Show system job events" (#4807)', () => {
    it('is off by default: no include_system_jobs parameter and no admin_job.* row listed', async () => {
        render(<AuditLogPage />);
        expect(await screen.findByText('row 2')).toBeInTheDocument();

        expect(screen.getByLabelText('Show system job events')).not.toBeChecked();
        expect(screen.queryByText('row 1')).not.toBeInTheDocument();
        expect(screen.queryByText(/anomaly alerts run/i)).not.toBeInTheDocument();
        expect(logCalls().length).toBeGreaterThan(0);
        for (const p of logCalls()) expect(p).not.toHaveProperty('include_system_jobs');
    });

    it('turning it on sends include_system_jobs=true, lists the heartbeat and records it in the URL', async () => {
        render(<AuditLogPage />);
        await screen.findByText('row 2');

        fireEvent.click(screen.getByLabelText('Show system job events'));

        await waitFor(() => expect(logCalls()).toContainEqual(expect.objectContaining({ include_system_jobs: true })));
        expect(await screen.findByText('row 1')).toBeInTheDocument();
        expect(screen.getByLabelText('Show system job events')).toBeChecked();
        expect(new URLSearchParams(window.location.search).get('system_jobs')).toBe('1');
    });

    it('turning it back off drops the parameter again and the heartbeat disappears', async () => {
        render(<AuditLogPage />);
        await screen.findByText('row 2');
        fireEvent.click(screen.getByLabelText('Show system job events'));
        await screen.findByText('row 1');

        apiGet.mockClear();
        fireEvent.click(screen.getByLabelText('Show system job events'));

        await waitFor(() => expect(screen.queryByText('row 1')).not.toBeInTheDocument());
        expect(logCalls().length).toBeGreaterThan(0);
        for (const p of logCalls()) expect(p).not.toHaveProperty('include_system_jobs');
        expect(new URLSearchParams(window.location.search).has('system_jobs')).toBe(false);
    });

    it('starts on from ?system_jobs=1 (a reload or a shared link keeps the view)', async () => {
        window.history.pushState({}, '', '/?system_jobs=1');
        render(<AuditLogPage />);

        expect(await screen.findByText('row 1')).toBeInTheDocument();
        expect(screen.getByLabelText('Show system job events')).toBeChecked();
        expect(logCalls()).toContainEqual(expect.objectContaining({ include_system_jobs: true }));
    });
});
