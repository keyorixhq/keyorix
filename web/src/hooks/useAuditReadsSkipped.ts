import { useSystemInfo } from '../features/dashboard/api';
import { userOwesMfaEnrolment } from '../features/auth/setup';
import { useAuthStore } from '../store/authStore';

/**
 * Whether successful secret reads are audited on this installation:
 * - 'skipped': the server runs with storage.database.insecure_audit_skip_reads
 *   (ADR-112 Amendment 4), so successful secret reads are not audited;
 * - 'audited': the server reported the setting is off;
 * - 'unknown': the flag could not be read (the caller lacks system.read and got
 *   a 403, the request failed or is still loading, the session cannot fetch it,
 *   or an older server omits the field).
 *
 * Read from GET /api/v1/system/info (security.audit_reads_skipped, the server's
 * AuditReadsSkipped). Pages that describe what the audit log records use it to
 * name the exception next to the claim; 'unknown' must never be shown as
 * 'audited' (ADR-130 rule 8: the weaker setting is visible wherever it applies).
 */
export type AuditReadsState = 'skipped' | 'audited' | 'unknown';

export const useAuditReadsState = (): AuditReadsState => {
    // An MFA-enrolment-confined session cannot read /system/info.
    const canFetchInfo = useAuthStore((s) => s.isAuthenticated && !userOwesMfaEnrolment(s.user));
    const { data: sysInfo, isSuccess } = useSystemInfo({ enabled: canFetchInfo });
    if (!isSuccess) {
        return 'unknown';
    }
    const skipped = sysInfo?.security?.audit_reads_skipped;
    if (skipped === true) {
        return 'skipped';
    }
    return skipped === false ? 'audited' : 'unknown';
};

/** Shown next to an audit claim when the server skips read audits. */
export const READS_NOT_AUDITED_NOTE =
    'Successful secret reads are not audited on this installation (insecure_audit_skip_reads).';

/** Shown next to an audit claim when the caller cannot see the server setting. */
export const READS_AUDIT_UNKNOWN_NOTE =
    'Whether successful secret reads are audited depends on the server setting insecure_audit_skip_reads, which your role cannot see; ask an administrator.';

/** The note to append to an audit claim for the given state, or null when reads are audited. */
export const auditReadsNote = (state: AuditReadsState): string | null => {
    if (state === 'skipped') {
        return READS_NOT_AUDITED_NOTE;
    }
    return state === 'unknown' ? READS_AUDIT_UNKNOWN_NOTE : null;
};
