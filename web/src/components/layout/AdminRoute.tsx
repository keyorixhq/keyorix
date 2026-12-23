import React from 'react';
import { ProtectedRoute } from './ProtectedRoute';
import { NotAvailable, type NotAvailableProps } from './NotAvailable';

interface AdminRouteProps {
    children: React.ReactNode;
    requiredPermissions?: string[];
    /**
     * When set, a signed-in non-admin sees a short page naming the area and saying whom to
     * ask, instead of a silent redirect to the dashboard. The server still refuses the
     * area's requests either way; this only changes what the user sees.
     */
    explain?: NotAvailableProps;
}

export const AdminRoute: React.FC<AdminRouteProps> = ({ children, requiredPermissions = [], explain }) => {
    return (
        <ProtectedRoute
            adminOnly
            requiredPermissions={requiredPermissions}
            notAdminContent={explain ? <NotAvailable {...explain} /> : undefined}
        >
            {children}
        </ProtectedRoute>
    );
};
