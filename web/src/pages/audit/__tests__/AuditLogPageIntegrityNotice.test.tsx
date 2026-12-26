import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen } from '../../../test/test-utils';
import { AuditLogPage } from '../AuditLogPage';

// ADR-134 D7: once the audit chain was restarted after a break, GET /audit/logs carries one
// integrity_notice and the page shows it as a banner. The real feed hook runs; only the HTTP
// client is faked.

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

const NOTICE =
    'The audit chain was restarted after a break. Events #1–#1041 belong to closed segment 1, BROKEN at #18 (segment restart #1, 2026-12-20). Do not treat the events of a closed segment as verified.';

const logs = [
    {
        id: 2,
        event_type: 'secret.read',
        actor: 'alice',
        actor_type: 'user',
        description: 'row 2',
        timestamp: '2026-11-12T10:00:00Z',
    },
];

function answer(notice?: { message: string }) {
    return async (url: string) =>
        url === '/api/v1/audit/logs'
            ? {
                  data: {
                      data: {
                          logs,
                          total: 1,
                          total_exact: true,
                          next_cursor: null,
                          ...(notice ? { integrity_notice: notice } : {}),
                      },
                  },
              }
            : { data: { data: { users: [] } } };
}

beforeEach(() => {
    vi.clearAllMocks();
    window.history.pushState({}, '', '/');
});

describe('AuditLogPage integrity notice (ADR-134 D7)', () => {
    it('shows the notice of a restarted chain as an alert banner above the list', async () => {
        apiGet.mockImplementation(answer({ message: NOTICE }));
        render(<AuditLogPage />);

        expect(await screen.findByText('row 2')).toBeInTheDocument();
        const banner = screen.getByTestId('audit-integrity-notice-banner');
        expect(banner).toHaveAttribute('role', 'alert');
        expect(banner).toHaveTextContent('Events #1–#1041 belong to closed segment 1, BROKEN at #18');
    });

    it('shows no banner when the response carries no notice', async () => {
        apiGet.mockImplementation(answer());
        render(<AuditLogPage />);

        expect(await screen.findByText('row 2')).toBeInTheDocument();
        expect(screen.queryByTestId('audit-integrity-notice-banner')).not.toBeInTheDocument();
    });
});
