import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen } from '../../../test/test-utils';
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

// ADR-126 2.12 / #5080: the Compliance page shows a tile for the server's own
// transport certificate. Its verdict is the `transport-certificate` row of the
// control matrix; the ids, names and detail lines below are the ones
// internal/core/transport_certificate.go sends.

const NAME = 'Server transport certificate';
const NO_FRAMEWORKS = { iso27001: ['A.8.24'], soc2: [], nis2: [], dora: [], ens: [] };

const transportControl = (status: string, detail: string) => ({
    id: 'transport-certificate',
    name: NAME,
    area: 'Cryptography',
    status,
    detail,
    frameworks: NO_FRAMEWORKS,
});

const matrix = (...controls: ReturnType<typeof transportControl>[]) => ({
    generatedAt: '2026-12-05T10:00:00Z',
    summary: { total: controls.length, pass: 0, gap: 0, notConfigured: 0 },
    controls,
});

const posture = () => ({
    generatedAt: '2026-12-05T10:00:00Z',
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
});

// The tile: the label's previous sibling is the coloured value, its next sibling the hint.
const tile = async () => {
    const label = await screen.findByText(NAME, { selector: 'div.text-xs' });
    return {
        value: label.previousElementSibling as HTMLElement,
        hint: label.nextElementSibling as HTMLElement | null,
        box: label.parentElement as HTMLElement,
    };
};

beforeEach(() => {
    vi.clearAllMocks();
    (complianceApi.getSoDViolations as any).mockResolvedValue([]);
    (complianceApi.getRiskExceptions as any).mockResolvedValue([]);
    (complianceApi.getDigest as any).mockRejectedValue({ response: { status: 403 } });
    (complianceApi.getPosture as any).mockResolvedValue(posture());
});

describe('CompliancePage transport certificate tile', () => {
    it('is green, "Valid", with the algorithm and expiry when the served certificate passes', async () => {
        const detail = 'certificate from the private CA, ECDSA-P256, expires 2027-02-03 (60 days left)';
        (complianceApi.getControls as any).mockResolvedValue(matrix(transportControl('pass', detail)));
        render(<CompliancePage />);

        const t = await tile();
        expect(t.value).toHaveTextContent('Valid');
        expect(t.value.style.color).toBe('var(--success)');
        expect(t.hint).toHaveTextContent(detail);
    });

    it('is amber, "Deviation", naming the end of the grace period, while cleartext is still allowed', async () => {
        const detail =
            'DEVIATION (upgrade grace period, ends with release v0.100.0) — the HTTP listener on 0.0.0.0 serves cleartext (no TLS) on the network';
        (complianceApi.getControls as any).mockResolvedValue(matrix(transportControl('gap', detail)));
        render(<CompliancePage />);

        const t = await tile();
        expect(t.value).toHaveTextContent('Deviation');
        expect(t.value.style.color).toBe('var(--warning)');
        // The end of the grace period is on the tile itself, not only behind the tooltip.
        expect(t.hint).toHaveTextContent('ends with release v0.100.0');
        expect(t.box.getAttribute('title')).toBe(detail);
    });

    it('is red, "Gap", with no grace wording, once the grace period is over or the certificate expired', async () => {
        const detail = 'the server certificate expired on 2026-12-01';
        (complianceApi.getControls as any).mockResolvedValue(matrix(transportControl('gap', detail)));
        render(<CompliancePage />);

        const t = await tile();
        expect(t.value).toHaveTextContent('Gap');
        expect(t.value.style.color).toBe('var(--error)');
        expect(t.hint).toHaveTextContent(detail);
        expect(t.hint).not.toHaveTextContent(/grace|deviation/i);
    });

    it('is amber, "Unknown", behind a proxy where the certificate is not observable', async () => {
        const detail = 'UNKNOWN — TLS terminated at the proxy: the certificate is not observable by Keyorix';
        (complianceApi.getControls as any).mockResolvedValue(matrix(transportControl('unknown', detail)));
        render(<CompliancePage />);

        const t = await tile();
        expect(t.value).toHaveTextContent('Unknown');
        expect(t.value.style.color).toBe('var(--warning)');
    });

    it('is neutral, "N/A", when no listener serves TLS and none is reachable', async () => {
        (complianceApi.getControls as any).mockResolvedValue(
            matrix(
                transportControl(
                    'not_configured',
                    'no listener serves TLS, and none is reachable from the network (loopback only)'
                )
            )
        );
        render(<CompliancePage />);

        const t = await tile();
        expect(t.value).toHaveTextContent('N/A');
        expect(t.value.style.color).toBe('var(--text-primary)');
    });

    it('is not shown when the matrix has no such control (403 or an older server)', async () => {
        (complianceApi.getControls as any).mockResolvedValue(matrix());
        render(<CompliancePage />);

        // The posture panel has rendered (its tiles are there) ...
        expect(await screen.findByText('Open anomalies (NIS2)')).toBeInTheDocument();
        // ... and the tile is simply absent.
        expect(screen.queryByText(NAME, { selector: 'div.text-xs' })).not.toBeInTheDocument();
    });
});
