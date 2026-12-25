import { describe, it, expect, beforeEach, vi } from 'vitest';
import { useAuthStore } from '../authStore';
import { authService } from '../../services/auth';
import type { User } from '../../types';

// WEB-5 evidence: "impersonation end is handled server-side".
//
// Ending impersonation must clear the client's impersonation state ONLY because
// the server's response (the follow-up GET /auth/profile) no longer reports it,
// and the store must not hold the impersonated session's credential, before or
// after the end. impersonation.test.ts covers the happy path, a failed request
// and a 401 after the end; this file pins the properties those leave open:
// no optimistic clear, the end response is not trusted, only whitelisted
// fields are copied from the profile, no credential is kept in state or
// storage, and a retry after a failure works.
//
// The real utils/auth and storage helpers run (only the network layer is
// mocked) so every key the store writes is visible to the scan.

vi.mock('../../services/auth', () => ({
    authService: {
        login: vi.fn(),
        verifyMfa: vi.fn(),
        logout: vi.fn(),
        refreshToken: vi.fn(),
        getProfile: vi.fn(),
        endImpersonation: vi.fn(),
    },
}));

const IMP_TOKEN = 'canary-impersonated-session-9c41e7';
const ADMIN_TOKEN = 'canary-admin-original-session-5b02d8';
const CANARIES = [IMP_TOKEN, ADMIN_TOKEN];

function shapes(secret: string): string[] {
    const b64 = btoa(secret);
    return [secret, encodeURIComponent(secret), b64, b64.replace(/=+$/, '')];
}

function backStorages() {
    const local = new Map<string, string>();
    const session = new Map<string, string>();
    const wire = (store: Storage, backing: Map<string, string>) => {
        vi.mocked(store.getItem).mockImplementation((k: string) => backing.get(k) ?? null);
        vi.mocked(store.setItem).mockImplementation((k: string, v: string) => {
            backing.set(k, String(v));
        });
        vi.mocked(store.removeItem).mockImplementation((k: string) => {
            backing.delete(k);
        });
        vi.mocked(store.clear).mockImplementation(() => backing.clear());
    };
    wire(localStorage, local);
    wire(sessionStorage, session);
    return { local, session };
}

// Everything the store holds (functions dropped) plus both storages, as one
// searchable text per location.
function surfaces(local: Map<string, string>, session: Map<string, string>): Record<string, string> {
    const state = JSON.stringify(useAuthStore.getState(), (_k, v) => (typeof v === 'function' ? undefined : v));
    const out: Record<string, string> = { state };
    for (const [k, v] of local) out[`localStorage[${k}]`] = `${k}=${v}`;
    for (const [k, v] of session) out[`sessionStorage[${k}]`] = `${k}=${v}`;
    return out;
}

function leaks(local: Map<string, string>, session: Map<string, string>): string[] {
    const found: string[] = [];
    for (const [where, text] of Object.entries(surfaces(local, session))) {
        for (const secret of CANARIES) {
            for (const shape of shapes(secret)) {
                if (text.includes(shape)) found.push(`${where} holds ${secret} as ${shape}`);
            }
        }
    }
    return found;
}

const makeUser = (id: number, username: string): User =>
    ({
        id,
        username,
        email: `${username}@example.com`,
        role: 'user',
        roles: [],
        permissions: [],
        preferences: {
            language: 'en',
            timezone: 'UTC',
            theme: 'system',
            notifications: { email: true, browser: true, sharing: true, security: true },
        },
        lastLogin: '2026-06-05T00:00:00Z',
    }) as User;

// A profile for the impersonated session. The credential-shaped extras are not
// part of the typed response (cookie auth keeps the session out of JS); they
// model a server or proxy bug, which the store must not turn into client state.
const impersonatingProfile = (extra: Record<string, unknown> = {}) =>
    ({
        ...makeUser(2, 'alice'),
        impersonation: {
            admin_id: 1,
            admin_username: 'admin',
            admin_display_name: 'Admin User',
            admin_token: ADMIN_TOKEN,
            admin_session_id: ADMIN_TOKEN,
        },
        token: IMP_TOKEN,
        session_token: IMP_TOKEN,
        ...extra,
    }) as never;

const adminProfile = () => ({ ...makeUser(1, 'admin') }) as never;

describe('WEB-5: impersonation end is handled server-side', () => {
    let local: Map<string, string>;
    let session: Map<string, string>;

    beforeEach(() => {
        vi.resetAllMocks();
        ({ local, session } = backStorages());
        useAuthStore.setState({
            user: makeUser(2, 'alice'),
            isAuthenticated: true,
            impersonatedBy: { adminId: 1, adminUsername: 'admin' },
            isLoading: false,
            hasCheckedAuth: true,
            error: null,
        });
    });

    it('scanner is not vacuous: finds a canary in the store state and in either storage', () => {
        expect(leaks(local, session)).toEqual([]);
        useAuthStore.setState({ error: `oops ${IMP_TOKEN}` });
        expect(leaks(local, session)).not.toEqual([]);
        useAuthStore.setState({ error: null });
        expect(leaks(local, session)).toEqual([]);
        session.set('k', btoa(ADMIN_TOKEN));
        expect(leaks(local, session)).not.toEqual([]);
        session.clear();
        local.set(`x-${encodeURIComponent(IMP_TOKEN)}`, 'v');
        expect(leaks(local, session)).not.toEqual([]);
    });

    it('does not clear impersonation optimistically: state is unchanged while the end request is in flight', async () => {
        let confirm!: () => void;
        vi.mocked(authService.endImpersonation).mockReturnValueOnce(
            new Promise<void>((resolve) => {
                confirm = resolve;
            })
        );
        vi.mocked(authService.getProfile).mockResolvedValueOnce(adminProfile());

        const ending = useAuthStore.getState().endImpersonation();

        // The request is out, the server has not answered.
        expect(authService.endImpersonation).toHaveBeenCalledOnce();
        expect(authService.getProfile).not.toHaveBeenCalled();
        let s = useAuthStore.getState();
        expect(s.impersonatedBy).toEqual({ adminId: 1, adminUsername: 'admin' });
        expect(s.user?.username).toBe('alice');
        expect(s.isAuthenticated).toBe(true);

        confirm();
        await ending;

        s = useAuthStore.getState();
        expect(s.impersonatedBy).toBeNull();
        expect(s.user?.username).toBe('admin');
    });

    it('trusts only the follow-up profile: a confirmed end whose profile still reports impersonation stays impersonating, whatever the end response says', async () => {
        // The end endpoint answers 2xx with a body claiming everything is fine.
        vi.mocked(authService.endImpersonation).mockResolvedValueOnce({
            impersonation: null,
            user: makeUser(1, 'admin'),
            message: 'impersonation ended',
        } as never);
        // The server's own view of the session disagrees (e.g. a stale replica).
        vi.mocked(authService.getProfile).mockResolvedValueOnce(impersonatingProfile());

        await useAuthStore.getState().endImpersonation();

        const s = useAuthStore.getState();
        expect(s.impersonatedBy).toEqual({
            adminId: 1,
            adminUsername: 'admin',
            adminDisplayName: 'Admin User',
        });
        expect(s.user?.username).toBe('alice');
        expect(s.isAuthenticated).toBe(true);
    });

    it('makes exactly one end call then one profile read, in that order, and touches no other auth endpoint', async () => {
        vi.mocked(authService.endImpersonation).mockResolvedValueOnce(undefined);
        vi.mocked(authService.getProfile).mockResolvedValueOnce(adminProfile());

        await useAuthStore.getState().endImpersonation();

        expect(authService.endImpersonation).toHaveBeenCalledOnce();
        expect(authService.getProfile).toHaveBeenCalledOnce();
        expect(vi.mocked(authService.endImpersonation).mock.invocationCallOrder[0]).toBeLessThan(
            vi.mocked(authService.getProfile).mock.invocationCallOrder[0]
        );
        // No client-side credential swap: nothing logs in, refreshes or logs out.
        expect(authService.login).not.toHaveBeenCalled();
        expect(authService.verifyMfa).not.toHaveBeenCalled();
        expect(authService.refreshToken).not.toHaveBeenCalled();
        expect(authService.logout).not.toHaveBeenCalled();
    });

    it('copies only adminId / adminUsername / adminDisplayName from the profile impersonation block', async () => {
        vi.mocked(authService.getProfile).mockResolvedValueOnce(impersonatingProfile());

        await useAuthStore.getState().checkAuth();

        const by = useAuthStore.getState().impersonatedBy;
        expect(by).toEqual({ adminId: 1, adminUsername: 'admin', adminDisplayName: 'Admin User' });
        expect(Object.keys(by as object).sort()).toEqual(['adminDisplayName', 'adminId', 'adminUsername']);
    });

    it('holds neither the impersonated nor the admin credential in state or storage, while impersonating or after the end', async () => {
        // While impersonating, the profile carries credential-shaped extras.
        vi.mocked(authService.getProfile).mockResolvedValueOnce(impersonatingProfile());
        await useAuthStore.getState().checkAuth();
        expect(useAuthStore.getState().impersonatedBy?.adminId).toBe(1);
        expect(leaks(local, session)).toEqual([]);
        expect(local.has('auth-storage')).toBe(true); // the write happened, so the scan means something

        // End it; the server restores the admin session.
        vi.mocked(authService.endImpersonation).mockResolvedValueOnce(undefined);
        vi.mocked(authService.getProfile).mockResolvedValueOnce(adminProfile());
        await useAuthStore.getState().endImpersonation();

        const s = useAuthStore.getState();
        expect(s.impersonatedBy).toBeNull();
        expect(s.user?.username).toBe('admin');
        expect(leaks(local, session)).toEqual([]);
        // The persisted snapshot is the admin, with no impersonation field at all.
        const persisted = JSON.parse(local.get('auth-storage') as string).state;
        expect(persisted.user.username).toBe('admin');
        expect(persisted).not.toHaveProperty('impersonatedBy');
        expect(session.size).toBe(0);
    });

    it('a failed end request keeps the impersonation view and a retry then succeeds from the server response', async () => {
        vi.mocked(authService.endImpersonation).mockRejectedValueOnce(new Error('network blip'));
        await expect(useAuthStore.getState().endImpersonation()).rejects.toThrow('network blip');
        expect(authService.getProfile).not.toHaveBeenCalled();
        expect(useAuthStore.getState().impersonatedBy).toEqual({ adminId: 1, adminUsername: 'admin' });

        vi.mocked(authService.endImpersonation).mockResolvedValueOnce(undefined);
        vi.mocked(authService.getProfile).mockResolvedValueOnce(adminProfile());
        await useAuthStore.getState().endImpersonation();

        expect(authService.endImpersonation).toHaveBeenCalledTimes(2);
        const s = useAuthStore.getState();
        expect(s.impersonatedBy).toBeNull();
        expect(s.user?.username).toBe('admin');
        expect(leaks(local, session)).toEqual([]);
    });
});
