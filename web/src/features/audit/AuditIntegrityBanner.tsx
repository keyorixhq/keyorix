import React from 'react';
import type { AuditIntegrityNotice } from './api';

/**
 * AuditIntegrityBanner shows the notice of a restarted audit chain (ADR-134 D7)
 * above a list of audit events: which events belong to a closed, broken segment.
 * The restart switched the tamper alarm off, so this is what still tells a
 * reader those rows are not verified. It cannot be dismissed.
 */
export const AuditIntegrityBanner: React.FC<{ notice: AuditIntegrityNotice | undefined }> = ({ notice }) => {
    if (!notice?.message) {
        return null;
    }
    return (
        <div
            role="alert"
            data-testid="audit-integrity-notice-banner"
            className="flex items-start gap-2 p-4 rounded-lg text-sm text-white"
            style={{ backgroundColor: 'var(--danger, #b91c1c)' }}
        >
            <span>
                <strong>Audit integrity notice.</strong> {notice.message}
            </span>
        </div>
    );
};
