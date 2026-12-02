import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, within } from '../../../test/test-utils';
import { CompliancePage } from '../CompliancePage';
import { complianceApi } from '../../../services/compliance';

vi.mock('../../../services/compliance', () => ({
    complianceApi: {
        getPosture: vi.fn(),
        getControls: vi.fn(),
        getSoDViolations: vi.fn(),
        getDigest: vi.fn(),
        placeLegalHold: vi.fn(),
        liftLegalHold: vi.fn(),
        getRiskExceptions: vi.fn(),
        createRiskException: vi.fn(),
        revokeRiskException: vi.fn(),
    },
}));

vi.mock('../../../services/client', () => ({
    apiClient: { get: vi.fn() },
}));

// READINESS-AUDIT-2 R0.2: on the demo box two controls read red, anomaly-detection (a
// high-severity alert is open) and emergency-access (a break-glass activation is unreviewed
// past its window). These tests pin when each one is green and when it is red, with the
// ids, names and detail lines the server's control matrix (internal/core/control_framework.go)
// sends, and the posture tiles that show the same facts.

const NO_FRAMEWORKS = { iso27001: [], soc2: [], nis2: [], dora: [], ens: [] };

const ANOMALY_NAME = 'Access-anomaly detection & response';
const EMERGENCY_NAME = 'Governed emergency (break-glass) access';

const control = (id: string, name: string, status: string, detail: string) => ({
    id,
    name,
    area: id === 'anomaly-detection' ? 'Detection' : 'Access governance',
    status,
    detail,
    frameworks: { ...NO_FRAMEWORKS, iso27001: ['A.5.15'] },
});

const matrix = (...controls: ReturnType<typeof control>[]) => ({
    generatedAt: '2026-12-01T10:00:00Z',
    summary: {
        total: controls.length,
        pass: controls.filter((c) => c.status === 'pass').length,
        gap: controls.filter((c) => c.status === 'gap').length,
        notConfigured: 0,
    },
    controls,
});

const posture = (over: Record<string, unknown> = {}) => ({
    generatedAt: '2026-12-01T10:00:00Z',
    auditIntegrity: { chainVerified: true, chainedEvents: 13, checkpointed: true },
    accessGovernance: {
        projects: 4,
        projectsWithOpenCampaign: 1,
        projectsNeverReviewed: 0,
        openCampaigns: 1,
        pendingItems: 0,
        projectsOverdue: 0,
        dormantRoleGrants: 0,
        sodViolations: 0,
    },
    rotation: { coveredSecrets: 10, overdue: 0, dueSoon: 0 },
    identity: { activeUsers: 5, usersWithSecondFactor: 5, secondFactorPercent: 100 },
    emergencyAccess: { activeActivations: 0, totalActivations: 0 },
    classification: { totalSecrets: 12, public: 0, internal: 0, confidential: 0, restricted: 0, unclassified: 0 },
    anomalies: { unacknowledged: 0, highSeverityOpen: 0 },
    legalHold: { active: false, reason: '' },
    retention: {
        enabled: false,
        anomalyAlertsDays: 0,
        closedAccessReviewsDays: 0,
        breakGlassDays: 0,
        resolvedAccessRequestsDays: 0,
    },
    ...over,
});

// The badge ("Pass" / "Gap") of the matrix row named `name`.
const badgeOf = async (name: string) => {
    const row = (await screen.findByText(name, { exact: false })).closest('li')!;
    return { row, badge: row.querySelector('span')! };
};

// The coloured value of the posture tile labelled `label`.
const tileValue = async (label: string) => (await screen.findByText(label)).previousElementSibling as HTMLElement;

beforeEach(() => {
    vi.clearAllMocks();
    (complianceApi.getSoDViolations as any).mockResolvedValue([]);
    (complianceApi.getRiskExceptions as any).mockResolvedValue([]);
    (complianceApi.getDigest as any).mockRejectedValue({ response: { status: 403 } });
    (complianceApi.getPosture as any).mockResolvedValue(posture());
});

describe('CompliancePage control matrix: anomaly-detection and emergency-access', () => {
    it('both controls are green, with "Pass", when nothing is open and nothing is unreviewed', async () => {
        (complianceApi.getControls as any).mockResolvedValue(
            matrix(
                control('anomaly-detection', ANOMALY_NAME, 'pass', '0 open anomalies (0 high severity)'),
                control(
                    'emergency-access',
                    EMERGENCY_NAME,
                    'pass',
                    '0 active, 0 total activations (all audited), 0 unreviewed past the window'
                )
            )
        );
        render(<CompliancePage />);

        for (const name of [ANOMALY_NAME, EMERGENCY_NAME]) {
            const { badge } = await badgeOf(name);
            expect(badge).toHaveTextContent('Pass');
            expect(badge.style.color).toBe('var(--success)');
        }
        expect(await screen.findByText('0 open anomalies (0 high severity)')).toBeInTheDocument();
    });

    it('anomaly-detection is red, "Gap", with the server detail when a high-severity alert is open', async () => {
        (complianceApi.getControls as any).mockResolvedValue(
            matrix(control('anomaly-detection', ANOMALY_NAME, 'gap', '3 open anomalies (2 high severity)'))
        );
        render(<CompliancePage />);

        const { row, badge } = await badgeOf(ANOMALY_NAME);
        expect(badge).toHaveTextContent('Gap');
        expect(badge.style.color).toBe('var(--error)');
        expect(within(row).getByText('3 open anomalies (2 high severity)')).toBeInTheDocument();
    });

    it('emergency-access is red, "Gap", when an activation is unreviewed past its window', async () => {
        (complianceApi.getControls as any).mockResolvedValue(
            matrix(
                control(
                    'emergency-access',
                    EMERGENCY_NAME,
                    'gap',
                    '0 active, 2 total activations (all audited), 1 unreviewed past the window'
                )
            )
        );
        render(<CompliancePage />);

        const { row, badge } = await badgeOf(EMERGENCY_NAME);
        expect(badge).toHaveTextContent('Gap');
        expect(badge.style.color).toBe('var(--error)');
        expect(within(row).getByText(/1 unreviewed past the window/)).toBeInTheDocument();
    });

    it('turns only the failing control red: anomaly-detection red with emergency-access still green', async () => {
        (complianceApi.getControls as any).mockResolvedValue(
            matrix(
                control('anomaly-detection', ANOMALY_NAME, 'gap', '1 open anomalies (1 high severity)'),
                control(
                    'emergency-access',
                    EMERGENCY_NAME,
                    'pass',
                    '0 active, 0 total activations (all audited), 0 unreviewed past the window'
                )
            )
        );
        render(<CompliancePage />);

        expect((await badgeOf(ANOMALY_NAME)).badge.style.color).toBe('var(--error)');
        expect((await badgeOf(EMERGENCY_NAME)).badge.style.color).toBe('var(--success)');
        expect(await screen.findByText(/2 controls · 1 pass · 1 gap/)).toBeInTheDocument();
    });
});

describe('CompliancePage posture tiles behind those two controls', () => {
    it('"Open anomalies" is green with none open', async () => {
        render(<CompliancePage />);
        const value = await tileValue('Open anomalies (NIS2)');
        expect(value).toHaveTextContent(/^0$/);
        expect(value.style.color).toBe('var(--success)');
    });

    it('"Open anomalies" is amber for unacknowledged alerts that are not high severity', async () => {
        (complianceApi.getPosture as any).mockResolvedValue(
            posture({ anomalies: { unacknowledged: 2, highSeverityOpen: 0 } })
        );
        render(<CompliancePage />);
        const value = await tileValue('Open anomalies (NIS2)');
        expect(value).toHaveTextContent(/^2$/);
        expect(value.style.color).toBe('var(--warning)');
    });

    it('"Open anomalies" is red and names the high-severity count when one is open', async () => {
        (complianceApi.getPosture as any).mockResolvedValue(
            posture({ anomalies: { unacknowledged: 3, highSeverityOpen: 2 } })
        );
        render(<CompliancePage />);
        const value = await tileValue('Open anomalies (NIS2)');
        expect(value).toHaveTextContent('3 (2 high)');
        expect(value.style.color).toBe('var(--error)');
    });

    it('"Break-glass degraded" is red, with "Review owed", while audit rows are owed', async () => {
        (complianceApi.getPosture as any).mockResolvedValue(
            posture({ emergencyAccess: { activeActivations: 0, totalActivations: 2, degradedActivations: 1 } })
        );
        render(<CompliancePage />);
        const value = await tileValue('Break-glass degraded (audit rows owed)');
        expect(value).toHaveTextContent(/^1$/);
        expect(value.style.color).toBe('var(--error)');
        expect(screen.getByText('Review owed')).toBeInTheDocument();
    });

    it('"Break-glass active / total" is amber while an activation is active, neutral otherwise', async () => {
        (complianceApi.getPosture as any).mockResolvedValue(
            posture({ emergencyAccess: { activeActivations: 1, totalActivations: 3 } })
        );
        const { unmount } = render(<CompliancePage />);
        const active = await tileValue('Break-glass active / total');
        expect(active).toHaveTextContent('1 / 3');
        expect(active.style.color).toBe('var(--warning)');
        unmount();

        (complianceApi.getPosture as any).mockResolvedValue(
            posture({ emergencyAccess: { activeActivations: 0, totalActivations: 3 } })
        );
        render(<CompliancePage />);
        const idle = await tileValue('Break-glass active / total');
        expect(idle).toHaveTextContent('0 / 3');
        expect(idle.style.color).toBe('var(--text-primary)');
    });
});
