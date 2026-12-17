import React, { useState } from 'react';
import { NoSymbolIcon } from '@heroicons/react/24/outline';
import { Button } from '../../components/ui/Button';
import { useConfirm } from '../../components/ui/useConfirm';
import { useRoles } from '../admin/useRbac';
import { useMachineRoles, useGrantMachineRole, useRevokeMachineRole } from './api';

/**
 * Roles of one machine identity in this project, next to its tokens: list them,
 * grant another, revoke one. Grants are project-wide (the whole project, every
 * environment). Grant and revoke need roles.assign at the project scope
 * (server-enforced); the list renders read-only for ordinary members.
 */
export const MachineRolesPanel: React.FC<{
    projectId: number;
    machineId: number;
    machineName: string;
    canManage: boolean;
}> = ({ projectId, machineId, machineName, canManage }) => {
    const { data: granted = [], isLoading } = useMachineRoles(projectId, machineId);
    const { data: allRoles = [] } = useRoles();
    const grant = useGrantMachineRole(projectId, machineId);
    const revoke = useRevokeMachineRole(projectId, machineId);
    const { requestConfirm, confirmDialog } = useConfirm();

    const [roleId, setRoleId] = useState('');
    const [error, setError] = useState('');

    const surface = (err: any, fallback: string) =>
        setError(err?.response?.data?.message ?? err?.response?.data?.error ?? fallback);

    // Roles that can be given inside a project and are not already granted here.
    const grantedIds = new Set(granted.map((r) => r.id));
    const options = allRoles.filter((r) => r.assignable_scope !== 'global' && !grantedIds.has(r.id));

    const handleGrant = () => {
        if (!roleId) return;
        setError('');
        grant.mutate(Number(roleId), {
            onSuccess: () => setRoleId(''),
            onError: (err) => surface(err, 'Failed to grant role.'),
        });
    };

    const handleRevoke = async (id: number, name: string) => {
        const ok = await requestConfirm({
            title: 'Revoke role',
            message: `Revoke role "${name}" from "${machineName}"? Its tokens lose what that role allowed in this project.`,
            confirmText: 'Revoke',
        });
        if (!ok) return;
        setError('');
        revoke.mutate(id, { onError: (err) => surface(err, 'Failed to revoke role.') });
    };

    const selectStyle: React.CSSProperties = {
        backgroundColor: 'var(--bg-app)',
        border: '1px solid var(--border)',
        color: 'var(--text-primary)',
    };

    return (
        <div className="px-4 py-3 border-t" style={{ borderColor: 'var(--border)' }} data-testid="machine-roles-panel">
            <h4 className="text-xs font-semibold mb-1.5" style={{ color: 'var(--text-primary)' }}>
                Roles in this project
            </h4>

            {error && (
                <div
                    className="rounded-lg px-3 py-2 text-xs mb-2"
                    style={{ backgroundColor: 'var(--error-subtle)', color: 'var(--error)' }}
                >
                    {error}
                </div>
            )}

            {isLoading ? (
                <p className="text-xs" style={{ color: 'var(--text-muted)' }}>
                    Loading roles…
                </p>
            ) : granted.length === 0 ? (
                <p className="text-xs" style={{ color: 'var(--text-muted)' }}>
                    No roles yet: this identity cannot read or write anything in this project.
                </p>
            ) : (
                <ul className="space-y-1">
                    {granted.map((r) => (
                        <li key={r.id} className="flex items-center gap-2 text-xs">
                            <span style={{ color: 'var(--text-primary)' }}>{r.name}</span>
                            {canManage && (
                                <button
                                    type="button"
                                    onClick={() => handleRevoke(r.id, r.name)}
                                    disabled={revoke.isPending}
                                    className="ml-auto p-1 rounded-sm transition-colors hover:bg-red-50 disabled:opacity-50"
                                    style={{ color: 'var(--error)' }}
                                    title={`Revoke ${r.name}`}
                                    aria-label={`Revoke role ${r.name} from ${machineName}`}
                                >
                                    <NoSymbolIcon className="h-4 w-4" />
                                </button>
                            )}
                        </li>
                    ))}
                </ul>
            )}

            {canManage && (
                <div className="flex items-center gap-2 mt-2">
                    <select
                        aria-label={`Role to grant to ${machineName}`}
                        value={roleId}
                        onChange={(e) => setRoleId(e.target.value)}
                        className="flex-1 min-w-[10rem] rounded-lg px-2 py-1 text-xs outline-hidden"
                        style={selectStyle}
                    >
                        <option value="">Choose a role…</option>
                        {options.map((r) => (
                            <option key={r.id} value={r.id}>
                                {r.name}
                            </option>
                        ))}
                    </select>
                    <Button type="button" size="sm" onClick={handleGrant} disabled={!roleId || grant.isPending}>
                        Grant role
                    </Button>
                </div>
            )}
            {confirmDialog}
        </div>
    );
};
