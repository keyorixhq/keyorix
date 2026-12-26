import React from 'react';
import { describe, it, expect, vi } from 'vitest';
import { renderHook, waitFor, act } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

// F11: a mutation whose variables carry a secret value (create / edit / rotate)
// keeps those variables in the MutationCache for gcTime after the form closes.
// The default is 5 minutes; these must evict at once (SENSITIVE_GC_TIME = 0).

const mocks = vi.hoisted(() => ({
    list: vi.fn(),
    create: vi.fn(),
    update: vi.fn(),
    rotate: vi.fn(),
    envList: vi.fn(),
}));

vi.mock('../../../services/secrets', () => ({
    secretsApi: {
        list: mocks.list,
        create: mocks.create,
        update: mocks.update,
        delete: vi.fn(),
        rotate: mocks.rotate,
    },
}));

vi.mock('../../../services/environments', () => ({
    environmentsApi: { list: mocks.envList },
}));

import { useCreateSecret, useUpdateSecret, useRotateSecret } from '../api';
import { useSecretsList } from '../useSecretsList';
import { useProjectSecrets } from '../useProjectSecrets';

function setup() {
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const wrapper = ({ children }: { children: React.ReactNode }) =>
        React.createElement(QueryClientProvider, { client }, children);
    mocks.list.mockResolvedValue({ data: [], total: 0 });
    mocks.envList.mockResolvedValue([]);
    mocks.create.mockResolvedValue({ id: 1 });
    mocks.update.mockResolvedValue({ id: 1 });
    mocks.rotate.mockResolvedValue({ id: 1 });
    return { client, wrapper };
}

const cachedGcTimes = (client: QueryClient) =>
    client
        .getMutationCache()
        .getAll()
        .map((m) => m.gcTime);

describe('secret-value mutations are evicted from the MutationCache at once (F11)', () => {
    it('useCreateSecret / useUpdateSecret / useRotateSecret (features/secrets/api.ts)', async () => {
        const { client, wrapper } = setup();
        const create = renderHook(() => useCreateSecret(), { wrapper });
        const update = renderHook(() => useUpdateSecret(1), { wrapper });
        const rotate = renderHook(() => useRotateSecret(1), { wrapper });
        await act(async () => {
            create.result.current.mutate({ name: 'a', type: 'password', value: 'v' } as never);
            update.result.current.mutate({ value: 'v2' });
            rotate.result.current.mutate('v3');
        });
        await waitFor(() => expect(client.getMutationCache().getAll()).toHaveLength(3));
        expect(cachedGcTimes(client)).toEqual([0, 0, 0]);
    });

    it('useSecretsList create / edit / rotate', async () => {
        const { client, wrapper } = setup();
        const { result } = renderHook(() => useSecretsList(), { wrapper });
        await act(async () => {
            result.current.createMutation.mutate({ name: 'a', type: 'password', value: 'v' } as never);
            result.current.editMutation.mutate({ id: 1, name: 'a', type: 'password', value: 'v2' });
            result.current.rotateMutation.mutate({ id: 1, newValue: 'v3' });
        });
        await waitFor(() => expect(client.getMutationCache().getAll()).toHaveLength(3));
        expect(cachedGcTimes(client)).toEqual([0, 0, 0]);
    });

    it('useProjectSecrets create / edit / rotate', async () => {
        const { client, wrapper } = setup();
        const { result } = renderHook(() => useProjectSecrets({ projectId: 5, environmentId: 3 }), { wrapper });
        await act(async () => {
            result.current.createMutation.mutate({ name: 'a', type: 'password', value: 'v' });
            result.current.editMutation.mutate({ id: 1, name: 'a', type: 'password', value: 'v2' });
            result.current.rotateMutation.mutate({ id: 1, newValue: 'v3' });
        });
        await waitFor(() => expect(client.getMutationCache().getAll()).toHaveLength(3));
        expect(cachedGcTimes(client)).toEqual([0, 0, 0]);
    });
});
