import React, { useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router';
import {
    PlusIcon,
    FolderIcon,
    MagnifyingGlassIcon,
    TrashIcon,
    ArrowPathIcon,
    PencilSquareIcon,
    ChevronUpIcon,
    ChevronDownIcon,
} from '@heroicons/react/24/outline';
import { useCan } from '../../features/auth/useCan';
import { useProjects, useCreateProject, useDeleteProject, useRestoreProject } from '../../features/projects/api';
import { ROUTES } from '../../constants';
import { Modal } from '../../components/ui/Modal';
import { Alert } from '../../components/ui/Alert';
import { Button } from '../../components/ui/Button';
import type { Project } from '../../services/projects';
import { apiErrorMessage } from '../../services/client';
import { EditProjectModal } from './EditProjectModal';
import { formatRelativeTime, formatDate } from '../../utils';

type SortKey = 'recent' | 'name';
type SortDir = 'asc' | 'desc';

// projectsListErrorMessage turns the list query's failure into something the
// reader can act on. This used to be one hardcoded string -- "Failed to load
// projects. Check that the backend is running." -- shown for every failure
// mode, which is actively wrong for the commonest one: a project-scoped user
// (system_viewer + project_viewer) is refused by a perfectly healthy server
// with 403, and was then sent off to diagnose infrastructure that is fine
// (#2819). Follows the pattern CompliancePage's postureErrorMessage and
// KeyorixConnectPage already use.
//
// 403 only, deliberately: a 404-specific branch here would be the start of an
// existence oracle (ADR-096 / #1645's 403-for-both convention), and there is
// no 404 to branch on anyway -- this is a collection listing, so a refusal
// discloses nothing about whether any particular project exists.
const projectsListErrorMessage = (error: unknown): string => {
    const status = (error as { response?: { status?: number } })?.response?.status;
    if (status === 403) {
        return 'You do not have permission to list projects. Ask an administrator to give you access to a project.';
    }
    return 'Failed to load projects. Check that the backend is running.';
};

// ── Create Project Modal ─────────────────────────────────────────────────────

interface CreateProjectModalProps {
    onClose: () => void;
}

const CreateProjectModal: React.FC<CreateProjectModalProps> = ({ onClose }) => {
    const [name, setName] = useState('');
    const [description, setDescription] = useState('');
    const [error, setError] = useState('');
    const createProject = useCreateProject();
    const navigate = useNavigate();

    const handleSubmit = async () => {
        if (!name.trim()) return;
        setError('');
        const payload = description.trim()
            ? { name: name.trim(), description: description.trim() }
            : { name: name.trim() };
        try {
            const project = await createProject.mutateAsync(payload);
            onClose();
            navigate(ROUTES.PROJECT_DETAIL(project.id));
        } catch (e) {
            // This catch used to be empty, with the comment "error shown via
            // authStore global handler". There is no such handler for a
            // mutation error -- authStore deals with 401 session expiry, not
            // arbitrary failures -- so the catch was a silent discard: the
            // server answered 409 "A project with that name already exists"
            // and the user saw the dialog sit there, unchanged, forever
            // (#2777). The message the server already took the trouble to
            // write is now shown, the same way the create-secret dialog does
            // it.
            setError(apiErrorMessage(e));
        }
    };

    return (
        <Modal isOpen onClose={onClose} title="New Project" size="sm" closeOnOverlayClick={false}>
            {error && <Alert className="mb-4" type="error" title="Failed to create project" message={error} />}

            <div className="space-y-4">
                <div>
                    <label
                        htmlFor="create-project-name"
                        className="block text-sm font-medium mb-1"
                        style={{ color: 'var(--text-secondary)' }}
                    >
                        Project name <span style={{ color: 'var(--error)' }}>*</span>
                    </label>
                    <input
                        id="create-project-name"
                        type="text"
                        value={name}
                        onChange={(e) => setName(e.target.value)}
                        onKeyDown={(e) => e.key === 'Enter' && handleSubmit()}
                        placeholder="e.g. backend-api"
                        autoFocus
                        className="w-full px-3 py-2 rounded-lg text-sm outline-hidden"
                        style={{
                            backgroundColor: 'var(--bg-app)',
                            border: '1px solid var(--border)',
                            color: 'var(--text-primary)',
                        }}
                    />
                </div>
                <div>
                    <label
                        htmlFor="create-project-description"
                        className="block text-sm font-medium mb-1"
                        style={{ color: 'var(--text-secondary)' }}
                    >
                        Description
                    </label>
                    <input
                        id="create-project-description"
                        type="text"
                        value={description}
                        onChange={(e) => setDescription(e.target.value)}
                        placeholder="Optional"
                        className="w-full px-3 py-2 rounded-lg text-sm outline-hidden"
                        style={{
                            backgroundColor: 'var(--bg-app)',
                            border: '1px solid var(--border)',
                            color: 'var(--text-primary)',
                        }}
                    />
                </div>
            </div>

            <p className="text-xs mt-3" style={{ color: 'var(--text-muted)' }}>
                Three environments (development, staging, production) will be created automatically.
            </p>

            <div className="flex justify-end gap-2 mt-6">
                <button
                    type="button"
                    onClick={onClose}
                    className="px-4 py-2 text-sm rounded-lg"
                    style={{ color: 'var(--text-secondary)', backgroundColor: 'var(--bg-subtle)' }}
                >
                    Cancel
                </button>
                <button
                    type="button"
                    onClick={handleSubmit}
                    disabled={!name.trim() || createProject.isPending}
                    className="px-4 py-2 text-sm rounded-lg font-medium disabled:opacity-50"
                    style={{ backgroundColor: 'var(--accent)', color: '#fff' }}
                >
                    {createProject.isPending ? 'Creating…' : 'Create Project'}
                </button>
            </div>
        </Modal>
    );
};

// ── Project Row ──────────────────────────────────────────────────────────────

interface ProjectRowProps {
    project: Project;
    onEditRequest: (project: Project) => void;
    onDeleteRequest: (project: Project) => void;
    onRestore: (project: Project) => void;
    restoring: boolean;
    canEdit: boolean;
    canDelete: boolean;
}

const ProjectRow: React.FC<ProjectRowProps> = ({
    project,
    onEditRequest,
    onDeleteRequest,
    onRestore,
    restoring,
    canEdit,
    canDelete,
}) => {
    const navigate = useNavigate();
    const deleted = project.deleted;
    return (
        <div
            role={deleted ? undefined : 'button'}
            tabIndex={deleted ? undefined : 0}
            onClick={() => {
                if (!deleted) navigate(ROUTES.PROJECT_DETAIL(project.id));
            }}
            onKeyDown={(e) => {
                if (!deleted && (e.key === 'Enter' || e.key === ' ')) {
                    navigate(ROUTES.PROJECT_DETAIL(project.id));
                }
            }}
            className={`flex items-center gap-4 px-4 py-3 rounded-lg transition-colors duration-100 group ${deleted ? '' : 'cursor-pointer'}`}
            style={{
                border: '1px solid var(--border)',
                backgroundColor: 'var(--bg-surface)',
                opacity: deleted ? 0.7 : 1,
            }}
            onMouseEnter={(e) => {
                if (!deleted) (e.currentTarget as HTMLElement).style.backgroundColor = 'var(--bg-subtle)';
            }}
            onMouseLeave={(e) => ((e.currentTarget as HTMLElement).style.backgroundColor = 'var(--bg-surface)')}
        >
            <div
                className="shrink-0 h-9 w-9 rounded-lg flex items-center justify-center"
                style={{ backgroundColor: 'var(--accent-subtle)' }}
            >
                <FolderIcon className="h-5 w-5" style={{ color: 'var(--accent)' }} />
            </div>

            <div className="flex-1 min-w-0">
                <p
                    className="text-sm font-medium truncate flex items-center gap-2"
                    style={{ color: 'var(--text-primary)' }}
                >
                    {project.name}
                    {deleted && (
                        <span
                            className="px-1.5 py-0.5 rounded text-[10px] font-semibold uppercase tracking-wide"
                            style={{ backgroundColor: 'var(--error-subtle)', color: 'var(--error)' }}
                        >
                            Deleted
                        </span>
                    )}
                </p>
                {project.description && (
                    <p className="text-xs truncate" style={{ color: 'var(--text-muted)' }}>
                        {project.description}
                    </p>
                )}
            </div>

            <div className="hidden sm:flex items-center gap-4 text-xs shrink-0" style={{ color: 'var(--text-muted)' }}>
                <span>
                    <span style={{ color: 'var(--text-secondary)' }}>{project.secretCount ?? 0}</span> secret
                    {project.secretCount === 1 ? '' : 's'}
                </span>
                <span>
                    <span style={{ color: 'var(--text-secondary)' }}>{project.environmentCount ?? 0}</span> env
                    {project.environmentCount === 1 ? '' : 's'}
                </span>
                {project.lastActivity && (
                    <span className="hidden md:block" title={`Last activity: ${formatDate(project.lastActivity)}`}>
                        {formatRelativeTime(project.lastActivity)}
                    </span>
                )}
                {deleted ? (
                    <button
                        type="button"
                        onClick={(e) => {
                            e.stopPropagation();
                            onRestore(project);
                        }}
                        disabled={restoring}
                        className="flex items-center gap-1 p-1.5 rounded-sm transition-colors disabled:opacity-50"
                        style={{ color: 'var(--accent)' }}
                        title="Restore project"
                    >
                        <ArrowPathIcon className="h-4 w-4" />
                        Restore
                    </button>
                ) : (
                    <>
                        {canEdit && (
                            <button
                                type="button"
                                onClick={(e) => {
                                    e.stopPropagation();
                                    onEditRequest(project);
                                }}
                                className="p-1.5 rounded-sm transition-colors hover:bg-black/5"
                                style={{ color: 'var(--text-muted)' }}
                                title="Edit project"
                            >
                                <PencilSquareIcon className="h-4 w-4" />
                            </button>
                        )}
                        {canDelete && (
                            <button
                                type="button"
                                onClick={(e) => {
                                    e.stopPropagation();
                                    onDeleteRequest(project);
                                }}
                                className="p-1.5 rounded-sm transition-colors hover:bg-red-50"
                                style={{ color: 'var(--error)' }}
                                title="Delete project"
                            >
                                <TrashIcon className="h-4 w-4" />
                            </button>
                        )}
                    </>
                )}
            </div>
        </div>
    );
};

// ── ProjectsListPage ─────────────────────────────────────────────────────────

export const ProjectsListPage: React.FC = () => {
    const can = useCan();
    // Coarse show/hide from the session's permission union (see useCan): the server
    // gates project create/update on secrets.write and delete on secrets.delete, scoped.
    const canCreate = can.writeSecrets;
    const [showDeleted, setShowDeleted] = useState(false);
    const { data: projects = [], isLoading, isError, error } = useProjects(showDeleted);
    const [sortKey, setSortKey] = useState<SortKey>('recent');
    const [sortDir, setSortDir] = useState<SortDir>('desc');
    const deleteProject = useDeleteProject();
    const restoreProject = useRestoreProject();
    const [search, setSearch] = useState('');
    const [searchParams] = useSearchParams();
    const [showCreate, setShowCreate] = useState(searchParams.get('new') === '1');
    const [projectToDelete, setProjectToDelete] = useState<Project | null>(null);
    const [projectToEdit, setProjectToEdit] = useState<Project | null>(null);
    const [deleteConfirm, setDeleteConfirm] = useState('');
    const [deleteError, setDeleteError] = useState('');

    const handleRestore = (project: Project) => {
        restoreProject.mutate(project.id);
    };

    const closeDeleteModal = () => {
        setProjectToDelete(null);
        setDeleteConfirm('');
        setDeleteError('');
        deleteProject.reset();
    };

    const handleDelete = () => {
        if (!projectToDelete) return;
        setDeleteError('');
        deleteProject.mutate(projectToDelete.id, {
            onSuccess: closeDeleteModal,
            onError: (err: any) => {
                setDeleteError(
                    err?.response?.data?.error ?? err?.response?.data?.message ?? 'Failed to delete project.'
                );
            },
        });
    };

    const filtered = search.trim()
        ? projects.filter(
              (p) =>
                  p.name.toLowerCase().includes(search.toLowerCase()) ||
                  (p.description ?? '').toLowerCase().includes(search.toLowerCase())
          )
        : projects;

    // One list, sorted by the chosen key/direction. "recent" sorts by last
    // activity (falling back to updatedAt); "name" sorts alphabetically. The
    // direction toggle flips ascending/descending for either.
    const sorted = [...filtered].sort((a, b) => {
        const base =
            sortKey === 'name'
                ? a.name.localeCompare(b.name)
                : (a.lastActivity ?? a.updatedAt ?? '').localeCompare(b.lastActivity ?? b.updatedAt ?? '');
        return sortDir === 'asc' ? base : -base;
    });

    return (
        <div className="p-6 max-w-4xl mx-auto">
            {/* Header */}
            <div className="flex items-center justify-between mb-6">
                <div>
                    <h1 className="text-2xl font-semibold" style={{ color: 'var(--text-primary)' }}>
                        Projects
                    </h1>
                    <p className="text-sm mt-0.5" style={{ color: 'var(--text-muted)' }}>
                        Each project has its own environments and secrets.
                    </p>
                </div>
                {canCreate && (
                    <button
                        type="button"
                        onClick={() => setShowCreate(true)}
                        className="flex items-center gap-1.5 px-3 py-2 rounded-lg text-sm font-medium"
                        style={{ backgroundColor: 'var(--accent)', color: '#fff' }}
                    >
                        <PlusIcon className="h-4 w-4" />
                        New Project
                    </button>
                )}
            </div>

            {/* Search + show-deleted toggle */}
            <div className="flex items-center gap-3 mb-6">
                <div className="relative flex-1">
                    <MagnifyingGlassIcon
                        className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4"
                        style={{ color: 'var(--text-muted)' }}
                    />
                    <input
                        type="text"
                        value={search}
                        onChange={(e) => setSearch(e.target.value)}
                        placeholder="Search projects…"
                        className="w-full pl-9 pr-4 py-2 rounded-lg text-sm outline-hidden"
                        style={{
                            backgroundColor: 'var(--bg-surface)',
                            border: '1px solid var(--border)',
                            color: 'var(--text-primary)',
                        }}
                    />
                </div>
                <label
                    htmlFor="show-deleted-checkbox"
                    className="flex items-center gap-2 text-sm shrink-0 cursor-pointer"
                    style={{ color: 'var(--text-secondary)' }}
                >
                    <input
                        id="show-deleted-checkbox"
                        type="checkbox"
                        checked={showDeleted}
                        onChange={(e) => setShowDeleted(e.target.checked)}
                    />{' '}
                    Show deleted
                </label>
            </div>

            {isLoading && (
                <div className="text-center py-16">
                    <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-blue-500 mx-auto mb-3" />
                    <p className="text-sm" style={{ color: 'var(--text-muted)' }}>
                        Loading projects…
                    </p>
                </div>
            )}

            {isError && !isLoading && (
                <div
                    className="rounded-lg px-4 py-3 text-sm"
                    style={{ backgroundColor: 'var(--error-subtle)', color: 'var(--error)' }}
                >
                    {projectsListErrorMessage(error)}
                </div>
            )}

            {!isLoading && !isError && (
                <>
                    {sorted.length > 0 && (
                        <>
                            {/* Sort toolbar */}
                            <div className="flex items-center justify-between mb-3">
                                <span
                                    className="text-xs uppercase tracking-wider"
                                    style={{ color: 'var(--text-muted)' }}
                                >
                                    {sorted.length} project{sorted.length === 1 ? '' : 's'}
                                </span>
                                <div className="flex items-center gap-1">
                                    <span className="text-xs mr-1" style={{ color: 'var(--text-muted)' }}>
                                        Sort
                                    </span>
                                    <button
                                        type="button"
                                        onClick={() => setSortKey('recent')}
                                        className="px-2 py-1 text-xs rounded-md transition-colors"
                                        style={
                                            sortKey === 'recent'
                                                ? { backgroundColor: 'var(--accent-subtle)', color: 'var(--accent)' }
                                                : { color: 'var(--text-secondary)' }
                                        }
                                    >
                                        Recent
                                    </button>
                                    <button
                                        type="button"
                                        onClick={() => setSortKey('name')}
                                        className="px-2 py-1 text-xs rounded-md transition-colors"
                                        style={
                                            sortKey === 'name'
                                                ? { backgroundColor: 'var(--accent-subtle)', color: 'var(--accent)' }
                                                : { color: 'var(--text-secondary)' }
                                        }
                                    >
                                        Name
                                    </button>
                                    <button
                                        type="button"
                                        onClick={() => setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'))}
                                        className="p-1 rounded-md transition-colors"
                                        style={{ color: 'var(--text-secondary)' }}
                                        title={
                                            sortDir === 'asc'
                                                ? 'Ascending — click for descending'
                                                : 'Descending — click for ascending'
                                        }
                                        aria-label="Toggle sort direction"
                                    >
                                        {sortDir === 'asc' ? (
                                            <ChevronUpIcon className="h-4 w-4" />
                                        ) : (
                                            <ChevronDownIcon className="h-4 w-4" />
                                        )}
                                    </button>
                                </div>
                            </div>

                            <div className="space-y-2">
                                {sorted.map((p) => (
                                    <ProjectRow
                                        key={p.id}
                                        project={p}
                                        onEditRequest={setProjectToEdit}
                                        onDeleteRequest={setProjectToDelete}
                                        onRestore={handleRestore}
                                        restoring={restoreProject.isPending && restoreProject.variables === p.id}
                                        canEdit={can.writeSecrets}
                                        canDelete={can.deleteSecrets}
                                    />
                                ))}
                            </div>
                        </>
                    )}

                    {/* Empty state — only when nothing at all */}
                    {filtered.length === 0 && (
                        <div className="text-center py-16 rounded-xl" style={{ border: '1px dashed var(--border)' }}>
                            <FolderIcon className="h-10 w-10 mx-auto mb-3" style={{ color: 'var(--text-muted)' }} />
                            {search ? (
                                <p className="text-sm" style={{ color: 'var(--text-muted)' }}>
                                    No projects match "<strong>{search}</strong>"
                                </p>
                            ) : (
                                <>
                                    <p className="text-sm font-medium mb-1" style={{ color: 'var(--text-secondary)' }}>
                                        No projects yet
                                    </p>
                                    <p className="text-xs mb-4" style={{ color: 'var(--text-muted)' }}>
                                        {canCreate
                                            ? 'Create your first project to start managing secrets.'
                                            : 'Ask an administrator to create a project or add you to one.'}
                                    </p>
                                    {canCreate && (
                                        <button
                                            type="button"
                                            onClick={() => setShowCreate(true)}
                                            className="px-4 py-2 rounded-lg text-sm font-medium"
                                            style={{ backgroundColor: 'var(--accent)', color: '#fff' }}
                                        >
                                            Create Project
                                        </button>
                                    )}
                                </>
                            )}
                        </div>
                    )}
                </>
            )}

            {showCreate && canCreate && <CreateProjectModal onClose={() => setShowCreate(false)} />}

            {projectToEdit && <EditProjectModal project={projectToEdit} onClose={() => setProjectToEdit(null)} />}

            {/* Delete confirmation modal */}
            <Modal isOpen={projectToDelete !== null} onClose={closeDeleteModal} title="Delete Project" size="sm">
                <div className="space-y-4">
                    {deleteError && <Alert type="error" title="Cannot delete project" message={deleteError} />}
                    {!deleteError && (
                        <>
                            <p className="text-sm" style={{ color: 'var(--text-secondary)' }}>
                                Delete project <span className="font-semibold">{projectToDelete?.name}</span>? All
                                secrets and environments will be soft-deleted. Type the project name to confirm.
                            </p>
                            <input
                                type="text"
                                value={deleteConfirm}
                                onChange={(e) => setDeleteConfirm(e.target.value)}
                                placeholder={projectToDelete?.name}
                                autoFocus
                                className="w-full rounded-lg border px-3 py-2 text-sm outline-hidden"
                                style={{
                                    backgroundColor: 'var(--bg-app)',
                                    color: 'var(--text-primary)',
                                    borderColor: 'var(--border)',
                                }}
                            />
                        </>
                    )}
                    <div className="flex justify-end gap-2 pt-2 border-t" style={{ borderColor: 'var(--border)' }}>
                        <Button variant="outline" onClick={closeDeleteModal}>
                            {deleteError ? 'Close' : 'Cancel'}
                        </Button>
                        {!deleteError && (
                            <Button
                                variant="destructive"
                                disabled={deleteConfirm !== projectToDelete?.name || deleteProject.isPending}
                                onClick={handleDelete}
                            >
                                {deleteProject.isPending ? 'Deleting…' : 'Delete'}
                            </Button>
                        )}
                    </div>
                </div>
            </Modal>
        </div>
    );
};
