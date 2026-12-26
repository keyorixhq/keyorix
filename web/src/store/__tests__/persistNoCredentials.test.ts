import { describe, it, expect, beforeEach, vi } from 'vitest';
import type { LoginResponse } from '../../types';

// WEB-3 evidence: "persist holds no credentials, skipHydration".
//
// After a login, nothing in localStorage or sessionStorage may hold a session
// token, the password that was typed, or a recovery code, and the persist
// middleware must not hydrate on store creation (skipHydration), so a
// tampered auth-storage entry is never trusted before checkAuth() runs.
//
// Unlike impersonation.test.ts / authStore.test.ts this file does NOT mock
// utils/auth: the real persistAuthData/clearPersistedAuthData and the real
// storage helper run, so every key the app writes is visible to the scan.
// Only the network layer (services/auth) is replaced.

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

const CANARY_PASSWORD = 'canary-pw-7Qx!zLm93';
const CANARY_TOKEN = 'canary-session-token-4f9a1c7e';
const CANARY_RECOVERY = 'canary-recovery-8d2b-61ce';
const CANARY_CHALLENGE = 'canary-mfa-challenge-b30d5a';
const CANARIES = [CANARY_PASSWORD, CANARY_TOKEN, CANARY_RECOVERY, CANARY_CHALLENGE];

// Every representation a canary could take once serialised: plain, URL-encoded,
// base64 (std and url-safe, padded or not) and JSON-escaped.
function shapes(secret: string): string[] {
    const b64 = btoa(secret);
    return [
        secret,
        encodeURIComponent(secret),
        b64,
        b64.replace(/=+$/, ''),
        b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''),
        JSON.stringify(secret).slice(1, -1),
    ];
}

// The global setup (src/test/setup.ts) installs bare vi.fn() storages. Back both
// with real Maps so what the app writes can be read back and scanned.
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

// Returns one finding per (storage, key-or-value, canary shape) that matches.
function scan(backings: Record<string, Map<string, string>>): string[] {
    const found: string[] = [];
    for (const [area, backing] of Object.entries(backings)) {
        for (const [key, value] of backing) {
            for (const secret of CANARIES) {
                for (const shape of shapes(secret)) {
                    if (key.includes(shape)) found.push(`${area} key ${key} contains ${secret}`);
                    if (value.includes(shape)) found.push(`${area}[${key}] contains ${secret} as ${shape}`);
                }
            }
        }
    }
    return found;
}

const loginResponse = (extra: Record<string, unknown> = {}): LoginResponse =>
    ({
        expires_at: '2030-01-01T00:00:00Z',
        absolute_expires_at: '2030-02-01T00:00:00Z',
        user_id: 5,
        username: 'bob',
        email: 'bob@example.com',
        role: 'user',
        roles: [],
        permissions: ['secrets:read'],
        ...extra,
    }) as LoginResponse;

// A response that carries credential-shaped fields the typed client should never
// see (cookie auth keeps the session out of JS). If the store ever copied the
// response wholesale into persisted state, these would land on disk.
const hostileFields = {
    token: CANARY_TOKEN,
    access_token: CANARY_TOKEN,
    session_token: CANARY_TOKEN,
    recovery_code: CANARY_RECOVERY,
    password: CANARY_PASSWORD,
};

type StoreModule = typeof import('../authStore');
type AuthServiceMock = typeof import('../../services/auth').authService;

// Fresh module graph per test: skipHydration is decided at store creation, so the
// storage has to be seeded BEFORE the module is imported.
async function freshStore(): Promise<{ useAuthStore: StoreModule['useAuthStore']; authService: AuthServiceMock }> {
    vi.resetModules();
    const { useAuthStore } = await import('../authStore');
    const { authService } = await import('../../services/auth');
    // A once-queue left by an earlier (failed) test must not leak into this one.
    for (const fn of Object.values(authService)) vi.mocked(fn).mockReset();
    return { useAuthStore, authService };
}

describe('WEB-3: persisted auth state holds no credentials', () => {
    let local: Map<string, string>;
    let session: Map<string, string>;

    beforeEach(() => {
        vi.clearAllMocks();
        ({ local, session } = backStorages());
    });

    it('scanner is not vacuous: finds every canary in every shape, in keys and values, in both storages', () => {
        for (const secret of CANARIES) {
            for (const shape of shapes(secret)) {
                local.clear();
                session.clear();
                local.set('k', `x${shape}y`);
                expect(scan({ localStorage: local, sessionStorage: session }), `local value ${shape}`).not.toEqual([]);
                local.clear();
                session.set('k', `x${shape}y`);
                expect(scan({ localStorage: local, sessionStorage: session }), `session value ${shape}`).not.toEqual(
                    []
                );
                session.clear();
                local.set(`k-${shape}`, 'v');
                expect(scan({ localStorage: local, sessionStorage: session }), `local key ${shape}`).not.toEqual([]);
            }
        }
        local.clear();
        session.clear();
        local.set('auth-storage', JSON.stringify({ state: { user: { username: 'bob' } }, version: 0 }));
        expect(scan({ localStorage: local, sessionStorage: session })).toEqual([]);
    });

    it('password login: no token, password or recovery code reaches localStorage or sessionStorage', async () => {
        const { useAuthStore, authService } = await freshStore();
        vi.mocked(authService.login).mockResolvedValueOnce(loginResponse(hostileFields));

        await useAuthStore.getState().login({ username: 'bob', password: CANARY_PASSWORD } as never);

        const s = useAuthStore.getState();
        expect(s.isAuthenticated).toBe(true);
        // The write actually happened (otherwise the scan proves nothing).
        expect(local.has('auth-storage')).toBe(true);
        const persisted = JSON.parse(local.get('auth-storage') as string);
        expect(Object.keys(persisted.state).sort()).toEqual(['isAuthenticated', 'user']);
        expect(persisted.state.user.permissions).toEqual([]);
        expect(scan({ localStorage: local, sessionStorage: session })).toEqual([]);
        expect(session.size).toBe(0);
    });

    it('MFA login with a recovery code: neither the challenge, the code nor any token is persisted at any step', async () => {
        const { useAuthStore, authService } = await freshStore();
        vi.mocked(authService.login).mockResolvedValueOnce({
            mfa_required: true,
            mfa_challenge: CANARY_CHALLENGE,
            totp_available: true,
        } as unknown as LoginResponse);
        vi.mocked(authService.verifyMfa).mockResolvedValueOnce(loginResponse(hostileFields));

        await useAuthStore.getState().login({ username: 'bob', password: CANARY_PASSWORD } as never);
        // Pending challenge: held in memory only, and the scan runs mid-flow too.
        expect(useAuthStore.getState().mfaChallenge?.challenge).toBe(CANARY_CHALLENGE);
        expect(scan({ localStorage: local, sessionStorage: session })).toEqual([]);

        await useAuthStore.getState().verifyMfa(CANARY_RECOVERY);

        expect(vi.mocked(authService.verifyMfa)).toHaveBeenCalledWith(CANARY_CHALLENGE, CANARY_RECOVERY);
        expect(useAuthStore.getState().isAuthenticated).toBe(true);
        expect(local.has('auth-storage')).toBe(true);
        expect(scan({ localStorage: local, sessionStorage: session })).toEqual([]);
        expect(session.size).toBe(0);
    });

    it('failed login and failed MFA verification do not write the typed password or code either', async () => {
        const { useAuthStore, authService } = await freshStore();
        vi.mocked(authService.login).mockRejectedValueOnce(new Error('invalid credentials'));
        await expect(
            useAuthStore.getState().login({ username: 'bob', password: CANARY_PASSWORD } as never)
        ).rejects.toThrow('invalid credentials');
        expect(scan({ localStorage: local, sessionStorage: session })).toEqual([]);

        vi.mocked(authService.login).mockResolvedValueOnce({
            mfa_required: true,
            mfa_challenge: CANARY_CHALLENGE,
        } as unknown as LoginResponse);
        vi.mocked(authService.verifyMfa).mockRejectedValueOnce(new Error('bad code'));
        await useAuthStore.getState().login({ username: 'bob', password: CANARY_PASSWORD } as never);
        await expect(useAuthStore.getState().verifyMfa(CANARY_RECOVERY)).rejects.toThrow('bad code');
        expect(scan({ localStorage: local, sessionStorage: session })).toEqual([]);
    });

    it('partialize drops credential-shaped fields even if they are put on the state, and keeps only user + isAuthenticated', async () => {
        const { useAuthStore } = await freshStore();
        useAuthStore.setState({
            user: {
                id: 1,
                username: 'bob',
                email: 'bob@example.com',
                role: 'user',
                roles: [],
                permissions: ['secrets:read'],
            } as never,
            isAuthenticated: true,
            mfaChallenge: { challenge: CANARY_CHALLENGE, totpAvailable: true, webauthnAvailable: false },
            error: `bad password ${CANARY_PASSWORD}`,
            ...({ token: CANARY_TOKEN, password: CANARY_PASSWORD, recoveryCode: CANARY_RECOVERY } as object),
        });

        const partialize = (useAuthStore.persist.getOptions() as { partialize?: (s: unknown) => object }).partialize;
        expect(partialize).toBeDefined();
        expect(Object.keys(partialize!(useAuthStore.getState())).sort()).toEqual(['isAuthenticated', 'user']);
        expect(scan({ localStorage: local, sessionStorage: session })).toEqual([]);
    });

    it('logout wipes auth-storage and both expiry keys; nothing credential-shaped is left behind', async () => {
        const { useAuthStore, authService } = await freshStore();
        vi.mocked(authService.login).mockResolvedValueOnce(loginResponse(hostileFields));
        vi.mocked(authService.logout).mockResolvedValueOnce(undefined);
        const original = window.location;
        Object.defineProperty(window, 'location', { configurable: true, value: { href: '', pathname: '/' } });
        try {
            await useAuthStore.getState().login({ username: 'bob', password: CANARY_PASSWORD } as never);
            expect(local.size).toBeGreaterThan(1); // auth-storage + expiry bookkeeping

            await useAuthStore.getState().logout();

            // persist re-writes a logged-out snapshot after clearing; it must be anonymous.
            const raw = local.get('auth-storage');
            if (raw !== undefined) {
                const state = JSON.parse(raw).state;
                expect(state.user).toBeNull();
                expect(state.isAuthenticated).toBe(false);
            }
            expect(scan({ localStorage: local, sessionStorage: session })).toEqual([]);
        } finally {
            Object.defineProperty(window, 'location', { configurable: true, value: original });
        }
    });
});

describe('WEB-3: skipHydration is honoured', () => {
    let local: Map<string, string>;

    beforeEach(() => {
        vi.clearAllMocks();
        ({ local } = backStorages());
    });

    const tampered = JSON.stringify({
        state: {
            user: { id: 1, username: 'mallory', role: 'admin', roles: ['admin'], permissions: ['*'] },
            isAuthenticated: true,
        },
        version: 0,
    });

    it('the persist options declare skipHydration: true', async () => {
        const { useAuthStore } = await freshStore();
        expect(useAuthStore.persist.getOptions().skipHydration).toBe(true);
    });

    it('a tampered auth-storage entry is NOT loaded on store creation, and the store starts unauthenticated and pending', async () => {
        local.set('auth-storage', tampered);

        const { useAuthStore } = await freshStore();

        const s = useAuthStore.getState();
        expect(s.isAuthenticated).toBe(false);
        expect(s.user).toBeNull();
        expect(s.isLoading).toBe(true);
        expect(s.hasCheckedAuth).toBe(false);
        expect(useAuthStore.persist.hasHydrated()).toBe(false);
        // Creating the store must not have rewritten the entry either.
        expect(local.get('auth-storage')).toBe(tampered);
    });

    it('hydration happens only on an explicit rehydrate(), and even then hasCheckedAuth stays false until checkAuth() resolves', async () => {
        local.set('auth-storage', tampered);
        const { useAuthStore, authService } = await freshStore();
        expect(useAuthStore.getState().isAuthenticated).toBe(false);

        await useAuthStore.persist.rehydrate();

        const afterRehydrate = useAuthStore.getState();
        expect(afterRehydrate.user?.username).toBe('mallory');
        expect(afterRehydrate.hasCheckedAuth).toBe(false);

        // The server has the last word: a 401 on the profile clears the tampered session.
        const original = window.location;
        Object.defineProperty(window, 'location', { configurable: true, value: { href: '', pathname: '/login' } });
        try {
            vi.mocked(authService.getProfile).mockRejectedValueOnce(new Error('unauthorized'));
            await useAuthStore.getState().checkAuth();
        } finally {
            Object.defineProperty(window, 'location', { configurable: true, value: original });
        }
        const settled = useAuthStore.getState();
        expect(settled.isAuthenticated).toBe(false);
        expect(settled.user).toBeNull();
        expect(settled.hasCheckedAuth).toBe(true);
    });
});
