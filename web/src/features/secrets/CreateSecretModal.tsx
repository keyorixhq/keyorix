import React from 'react';
import { SecretType } from '../../types';
import { Modal } from '../../components/ui/Modal';
import { Alert } from '../../components/ui/Alert';
import { Button } from '../../components/ui/Button';
import { Select } from '../../components/ui/Select';
import { generateSecret } from '../../utils';
import { SECRET_TYPES } from './listConstants';

const TYPE_OPTIONS = SECRET_TYPES.filter((t) => t.value !== 'all') as { value: SecretType; label: string }[];

/** Every control of the form, in order. Both entry points must render exactly these. */
export const CREATE_SECRET_FIELD_IDS = [
    'create-secret-name',
    'create-secret-value',
    'create-secret-type',
    'create-secret-project',
    'create-secret-environment',
];

interface Option {
    id: number;
    name: string;
}

export interface CreateSecretModalProps {
    isOpen: boolean;
    onClose: () => void;
    onSubmit: (e: React.SubmitEvent<HTMLFormElement>) => void;
    name: string;
    setName: (v: string) => void;
    value: string;
    setValue: (v: string) => void;
    type: SecretType;
    setType: (v: SecretType) => void;
    error: string;
    projectId: number;
    setProjectId: (v: number) => void;
    projects: Option[];
    environmentId: number;
    setEnvironmentId: (v: number) => void;
    environments: Option[];
    nameHint: string;
    namePatternUnsafe: boolean;
    isPending: boolean;
    /**
     * Project and environment sit in a "More options" section that starts
     * collapsed. Used where the page already fixes them (a project's own
     * Secrets tab); the same fields, validation and submit apply either way.
     */
    collapseTarget?: boolean;
}

const LABEL = 'block text-sm font-medium text-base-secondary dark:text-base-muted mb-1';

// The one create-secret form. The All-Secrets page and a project's Secrets tab
// both render it, so a field or validation added here reaches both.
export const CreateSecretModal: React.FC<CreateSecretModalProps> = ({
    isOpen,
    onClose,
    onSubmit,
    name,
    setName,
    value,
    setValue,
    type,
    setType,
    error,
    projectId,
    setProjectId,
    projects,
    environmentId,
    setEnvironmentId,
    environments,
    nameHint,
    namePatternUnsafe,
    isPending,
    collapseTarget = false,
}) => {
    const selectedEnv = environments.find((env) => env.id === environmentId);
    return (
        <Modal isOpen={isOpen} onClose={onClose} title="New Secret" size="md" closeOnOverlayClick={false}>
            <form onSubmit={onSubmit} className="space-y-4" data-testid="create-secret-form">
                {error && <Alert type="error" title="Failed to create secret" message={error} />}
                <div>
                    <label htmlFor="create-secret-name" className={LABEL}>
                        Name <span className="text-red-500">*</span>
                    </label>
                    <input
                        id="create-secret-name"
                        type="text"
                        required
                        value={name}
                        onChange={(e) => setName(e.target.value)}
                        className="w-full rounded-md border border-gray-300 dark:border-gray-600 bg-surface  px-3 py-2 text-sm text-base-primary  focus:outline-hidden focus:ring-2 focus:ring-blue-500"
                    />
                    {nameHint && <p className="mt-1 text-xs text-base-muted">Naming policy: {nameHint}.</p>}
                    {namePatternUnsafe && (
                        <p className="mt-1 text-xs text-amber-600">
                            This naming pattern can&apos;t be safely checked in your browser and won&apos;t be validated
                            here; the server will still enforce it when you submit.
                        </p>
                    )}
                </div>
                <div>
                    <div className="flex items-center justify-between mb-1">
                        <label htmlFor="create-secret-value" className="block text-sm font-medium text-base-secondary">
                            Value <span className="text-red-500">*</span>
                        </label>
                        <button
                            type="button"
                            onClick={() => setValue(generateSecret())}
                            className="text-xs font-medium transition-colors"
                            style={{ color: 'var(--accent-text)' }}
                        >
                            ↻ Generate
                        </button>
                    </div>
                    <textarea
                        id="create-secret-value"
                        required
                        rows={3}
                        value={value}
                        onChange={(e) => setValue(e.target.value)}
                        className="w-full rounded-md border px-3 py-2 text-sm font-mono focus:outline-hidden focus:ring-2 focus:ring-blue-500 resize-none"
                        style={{
                            backgroundColor: 'var(--bg-app)',
                            color: 'var(--text-primary)',
                            borderColor: 'var(--border-strong)',
                        }}
                    />
                </div>
                <div>
                    <label htmlFor="create-secret-type" className={LABEL}>
                        Type
                    </label>
                    <Select
                        id="create-secret-type"
                        value={type}
                        onChange={(e) => setType(e.target.value as SecretType)}
                        options={TYPE_OPTIONS}
                    />
                </div>
                <details open={!collapseTarget} data-testid="create-secret-more-options">
                    <summary className="cursor-pointer text-sm font-medium text-base-secondary mb-2">
                        More options
                        {collapseTarget && selectedEnv && (
                            <span className="ml-2 text-xs font-normal text-base-muted">
                                Environment: {selectedEnv.name}
                            </span>
                        )}
                    </summary>
                    <div className="grid grid-cols-2 gap-3">
                        <div>
                            <label htmlFor="create-secret-project" className={LABEL}>
                                Project <span className="text-red-500">*</span>
                            </label>
                            <Select
                                id="create-secret-project"
                                value={String(projectId)}
                                onChange={(e) => setProjectId(Number(e.target.value))}
                                options={projects.map((p) => ({ value: String(p.id), label: p.name }))}
                            />
                        </div>
                        <div>
                            <label htmlFor="create-secret-environment" className={LABEL}>
                                Environment <span className="text-red-500">*</span>
                            </label>
                            <Select
                                id="create-secret-environment"
                                value={String(environmentId)}
                                onChange={(e) => setEnvironmentId(Number(e.target.value))}
                                options={environments.map((env) => ({ value: String(env.id), label: env.name }))}
                            />
                        </div>
                    </div>
                </details>
                <div className="flex items-center justify-end space-x-3 pt-4 border-t border-base ">
                    <Button type="button" variant="outline" onClick={onClose} disabled={isPending}>
                        Cancel
                    </Button>
                    <Button data-testid="create-secret-submit" type="submit" disabled={isPending}>
                        {isPending ? 'Creating…' : 'Create Secret'}
                    </Button>
                </div>
            </form>
        </Modal>
    );
};
