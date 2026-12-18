import { useSystemInfo } from '../features/dashboard/api';
import { userOwesMfaEnrolment } from '../features/auth/setup';
import { useAuthStore } from '../store/authStore';

/**
 * True while the server runs with storage.database.insecure_audit_skip_reads
 * (ADR-112 Amendment 4): successful secret reads are not audited. Read from
 * GET /api/v1/system/info (security.audit_reads_skipped, the server's
 * AuditReadsSkipped). Pages that describe what the audit log records use it to
 * name the exception next to the claim.
 */
export const useAuditReadsSkipped = (): boolean => {
    // An MFA-enrolment-confined session cannot read /system/info.
    const canFetchInfo = useAuthStore((s) => s.isAuthenticated && !userOwesMfaEnrolment(s.user));
    const { data: sysInfo } = useSystemInfo({ enabled: canFetchInfo });
    return sysInfo?.security?.audit_reads_skipped === true;
};
