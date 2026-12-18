import React from 'react';

export interface NotAvailableProps {
    /** Name of the area, as it appears in the menu (e.g. "Access Control"). */
    area: string;
    /** One sentence: what the area is for. */
    purpose: string;
}

// Shown in place of an administrator area to a signed-in user who may not use it. It
// only explains; it renders no server data and mounts none of the area's components, so
// no request for admin data is made. The server still refuses those requests itself.
export const NotAvailable: React.FC<NotAvailableProps> = ({ area, purpose }) => (
    <div className="max-w-2xl mx-auto px-6 py-8" data-testid="not-available">
        <h1 className="text-2xl font-bold tracking-tight" style={{ color: 'var(--text-primary)' }}>
            {area}
        </h1>
        <p className="mt-3 text-sm" style={{ color: 'var(--text-secondary)' }}>
            {purpose}
        </p>
        <p className="mt-3 text-sm" style={{ color: 'var(--text-secondary)' }}>
            Your account does not have access to this area. If you need it, ask your administrator.
        </p>
    </div>
);
