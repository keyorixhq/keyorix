import { describe, it, expect, vi, beforeEach } from 'vitest';
import { renderHook } from '@testing-library/react';
import { auditReadsNote, useAuditReadsState } from '../useAuditReadsSkipped';
import { useAuthStore } from '../../store/authStore';
import type { User } from '../../types';

// The /system/info query result; each test sets the React Query shape it needs.
const useSystemInfo = vi.fn();
vi.mock('../../features/dashboard/api', () => ({
    useSystemInfo: (...args: unknown[]) => useSystemInfo(...args),
}));

// REVFIX-5746-1 F1: GET /system/info needs system.read, which viewer, project_auditor and
// project_admin lack. A 403, an error or a pending request must read as 'unknown', never 'audited'.
describe('useAuditReadsState', () => {
    beforeEach(() => {
        useSystemInfo.mockReset();
        useAuthStore.setState({ isAuthenticated: true, user: { id: 1 } as unknown as User });
    });

    it.each([
        ['the request failed (403 without system.read)', { isError: true, isSuccess: false }],
        ['the request is still loading', { isLoading: true, isSuccess: false }],
        ['the query is disabled', { isSuccess: false }],
        ['an older server omits the field', { isSuccess: true, data: { security: {} } }],
    ])('is unknown when %s', (_name, result) => {
        useSystemInfo.mockReturnValue(result);
        const { result: hook } = renderHook(() => useAuditReadsState());
        expect(hook.current).toBe('unknown');
    });

    it('is audited only when the server reports the setting off', () => {
        useSystemInfo.mockReturnValue({ isSuccess: true, data: { security: { audit_reads_skipped: false } } });
        const { result } = renderHook(() => useAuditReadsState());
        expect(result.current).toBe('audited');
    });

    it('is skipped when the server reports the setting on', () => {
        useSystemInfo.mockReturnValue({ isSuccess: true, data: { security: { audit_reads_skipped: true } } });
        const { result } = renderHook(() => useAuditReadsState());
        expect(result.current).toBe('skipped');
    });

    it('does not fetch for an MFA-enrolment-confined session, and stays unknown', () => {
        useAuthStore.setState({
            isAuthenticated: true,
            user: { id: 1, pendingSteps: ['enroll_mfa'] } as unknown as User,
        });
        useSystemInfo.mockReturnValue({ isSuccess: false });
        const { result } = renderHook(() => useAuditReadsState());
        expect(useSystemInfo).toHaveBeenCalledWith({ enabled: false });
        expect(result.current).toBe('unknown');
    });
});

describe('auditReadsNote', () => {
    it('names the exception, hedges the unknown case, and adds nothing when reads are audited', () => {
        expect(auditReadsNote('skipped')).toMatch(/not audited on this installation/);
        expect(auditReadsNote('unknown')).toMatch(/your role cannot see; ask an administrator/);
        expect(auditReadsNote('audited')).toBeNull();
    });
});
