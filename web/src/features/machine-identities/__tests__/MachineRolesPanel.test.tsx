import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '../../../test/test-utils';
import { answerConfirm } from '../../../test/confirm';
import { MachineRolesPanel } from '../MachineRolesPanel';

// The panel is driven through the real hooks and services; only the HTTP client is mocked.
const mocks = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), delete: vi.fn() }));

vi.mock('../../../services/client', () => ({
    apiClient: { get: mocks.get, post: mocks.post, delete: mocks.delete },
}));

const ROLES_URL = '/api/v1/projects/3/machine-identities/9/roles';

const catalog = [
    { id: 1, name: 'project_admin', description: '', bypasses_permission_checks: false, assignable_scope: 'project' },
    {
        id: 2,
        name: 'project_developer',
        description: '',
        bypasses_permission_checks: false,
        assignable_scope: 'project',
    },
    { id: 3, name: 'project_viewer', description: '', bypasses_permission_checks: false, assignable_scope: 'any' },
    { id: 4, name: 'system_admin', description: '', bypasses_permission_checks: true, assignable_scope: 'global' },
];

let granted: Array<{ id: number; name: string }> = [];

beforeEach(() => {
    vi.clearAllMocks();
    granted = [{ id: 3, name: 'project_viewer' }];
    mocks.get.mockImplementation(async (url: string) => {
        if (url === ROLES_URL) return { data: { data: { roles: granted } } };
        if (url === '/api/v1/roles') return { data: { data: { roles: catalog } } };
        throw new Error(`unexpected GET ${url}`);
    });
    mocks.post.mockResolvedValue({ data: {} });
    mocks.delete.mockResolvedValue({ data: {} });
});

const renderPanel = (canManage = true) =>
    render(<MachineRolesPanel projectId={3} machineId={9} machineName="ci-runner" canManage={canManage} />);

describe('MachineRolesPanel', () => {
    it('lists the roles the identity already has', async () => {
        renderPanel();
        expect(await screen.findByText('project_viewer')).toBeInTheDocument();
    });

    it('grants the chosen role at project scope, offering only unheld project-assignable roles', async () => {
        renderPanel();
        await screen.findByText('project_viewer');
        const picker = await screen.findByLabelText('Role to grant to ci-runner');
        await waitFor(() => expect(screen.getByRole('option', { name: 'project_admin' })).toBeInTheDocument());

        const offered = screen.getAllByRole('option').map((o) => o.textContent);
        expect(offered).toEqual(['Choose a role…', 'project_admin', 'project_developer']);

        expect(screen.getByRole('button', { name: 'Grant role' })).toBeDisabled();
        fireEvent.change(picker, { target: { value: '2' } });
        fireEvent.click(screen.getByRole('button', { name: 'Grant role' }));

        await waitFor(() => expect(mocks.post).toHaveBeenCalledWith(ROLES_URL, { role_id: 2 }));
    });

    it('revokes a role after confirmation', async () => {
        renderPanel();
        fireEvent.click(await screen.findByRole('button', { name: 'Revoke role project_viewer from ci-runner' }));
        await answerConfirm(
            'Revoke role "project_viewer" from "ci-runner"? Its tokens lose what that role allowed in this project.',
            'accept'
        );
        await waitFor(() => expect(mocks.delete).toHaveBeenCalledWith(`${ROLES_URL}/3`));
    });

    it('does not revoke when the confirmation is declined', async () => {
        renderPanel();
        fireEvent.click(await screen.findByRole('button', { name: 'Revoke role project_viewer from ci-runner' }));
        await answerConfirm(
            'Revoke role "project_viewer" from "ci-runner"? Its tokens lose what that role allowed in this project.',
            'cancel'
        );
        expect(mocks.delete).not.toHaveBeenCalled();
    });

    it('shows the server refusal when a grant fails', async () => {
        mocks.post.mockRejectedValue({ response: { data: { message: 'role is not assignable here' } } });
        renderPanel();
        await screen.findByText('project_viewer');
        await waitFor(() => expect(screen.getByRole('option', { name: 'project_admin' })).toBeInTheDocument());
        fireEvent.change(screen.getByLabelText('Role to grant to ci-runner'), { target: { value: '1' } });
        fireEvent.click(screen.getByRole('button', { name: 'Grant role' }));

        expect(await screen.findByText('role is not assignable here')).toBeInTheDocument();
    });

    it('is read-only for someone who cannot manage: no grant picker and no revoke button', async () => {
        renderPanel(false);
        expect(await screen.findByText('project_viewer')).toBeInTheDocument();
        expect(screen.queryByLabelText('Role to grant to ci-runner')).not.toBeInTheDocument();
        expect(screen.queryByRole('button')).not.toBeInTheDocument();
    });

    it('says what an identity with no roles can do', async () => {
        granted = [];
        renderPanel();
        expect(await screen.findByText(/No roles yet/)).toBeInTheDocument();
    });
});
