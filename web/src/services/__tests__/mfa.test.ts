import { describe, it, expect, vi, beforeEach } from 'vitest';

vi.mock('../client', () => ({
    apiClient: {
        get: vi.fn(),
        post: vi.fn(),
    },
}));

import { apiClient } from '../client';
import { mfaApi } from '../mfa';

const mock = apiClient as unknown as {
    get: ReturnType<typeof vi.fn>;
    post: ReturnType<typeof vi.fn>;
};

beforeEach(() => vi.clearAllMocks());

// ── enroll ────────────────────────────────────────────────────────────────────

describe('mfaApi.enroll', () => {
    it('POSTs an empty body and returns the otpauth URI and secret', async () => {
        const enrollment = { otpauth_uri: 'otpauth://totp/Keyorix', secret: 'JBSWY3DPEHPK3PXP' };
        mock.post.mockResolvedValueOnce({ data: { data: enrollment } });
        const result = await mfaApi.enroll();
        expect(mock.post).toHaveBeenCalledWith('/api/v1/auth/mfa/enroll', {});
        expect(result).toEqual(enrollment);
    });
});

// ── activate ──────────────────────────────────────────────────────────────────

describe('mfaApi.activate', () => {
    it('POSTs the code and password, and returns the recovery codes', async () => {
        mock.post.mockResolvedValueOnce({ data: { data: { recovery_codes: ['abc123', 'def456'] } } });
        const result = await mfaApi.activate('123456', 'hunter2');
        expect(mock.post).toHaveBeenCalledWith('/api/v1/auth/mfa/activate', { code: '123456', password: 'hunter2' });
        expect(result).toEqual(['abc123', 'def456']);
    });

    it('returns [] when recovery_codes is missing', async () => {
        mock.post.mockResolvedValueOnce({ data: { data: {} } });
        await expect(mfaApi.activate('123456', 'hunter2')).resolves.toEqual([]);
    });
});

// ── disable ───────────────────────────────────────────────────────────────────

describe('mfaApi.disable', () => {
    it('POSTs the proof as-is', async () => {
        mock.post.mockResolvedValueOnce({ data: {} });
        await mfaApi.disable({ code: '123456' });
        expect(mock.post).toHaveBeenCalledWith('/api/v1/auth/mfa/disable', { code: '123456' });
    });

    it('supports password-based proof', async () => {
        mock.post.mockResolvedValueOnce({ data: {} });
        await mfaApi.disable({ password: 'hunter2' });
        expect(mock.post).toHaveBeenCalledWith('/api/v1/auth/mfa/disable', { password: 'hunter2' });
    });
});

// ── recoveryCodesStatus ───────────────────────────────────────────────────────

describe('mfaApi.recoveryCodesStatus', () => {
    it('returns the remaining/total counts', async () => {
        mock.get.mockResolvedValueOnce({ data: { data: { remaining: 3, total: 10 } } });
        const result = await mfaApi.recoveryCodesStatus();
        expect(mock.get).toHaveBeenCalledWith('/api/v1/auth/mfa/recovery-codes');
        expect(result).toEqual({ remaining: 3, total: 10 });
    });
});

// ── regenerateRecoveryCodes ───────────────────────────────────────────────────

describe('mfaApi.regenerateRecoveryCodes', () => {
    it('POSTs the proof and returns the new recovery codes', async () => {
        mock.post.mockResolvedValueOnce({ data: { data: { recovery_codes: ['new1', 'new2'] } } });
        const result = await mfaApi.regenerateRecoveryCodes({ code: '123456' });
        expect(mock.post).toHaveBeenCalledWith('/api/v1/auth/mfa/recovery-codes/regenerate', { code: '123456' });
        expect(result).toEqual(['new1', 'new2']);
    });

    it('returns [] when recovery_codes is missing', async () => {
        mock.post.mockResolvedValueOnce({ data: { data: {} } });
        await expect(mfaApi.regenerateRecoveryCodes({ password: 'hunter2' })).resolves.toEqual([]);
    });
});

// ── passkey step-up ceremony ──────────────────────────────────────────────────

describe('mfaApi.confirmSessionWithPasskey', () => {
    const options = { publicKey: { challenge: 'AQID', allowCredentials: [{ id: 'BAUG', type: 'public-key' }] } };
    const begin = { data: { data: { publicKey: options, webauthn_session: 'sess' } } };
    const assertion = {
        id: 'cred',
        rawId: new Uint8Array([4, 5, 6]).buffer,
        type: 'public-key',
        response: {
            authenticatorData: new Uint8Array([1]).buffer,
            clientDataJSON: new Uint8Array([2]).buffer,
            signature: new Uint8Array([3]).buffer,
            userHandle: null,
        },
        getClientExtensionResults: () => ({}),
    };
    const setCredentials = (get: unknown) => {
        vi.stubGlobal('PublicKeyCredential', function () {});
        Object.defineProperty(navigator, 'credentials', { value: { get }, configurable: true });
    };

    it('begins, asks the browser with decoded options, and finishes with the encoded assertion', async () => {
        const get = vi.fn().mockResolvedValue(assertion);
        setCredentials(get);
        mock.post
            .mockResolvedValueOnce(begin)
            .mockResolvedValueOnce({ data: { data: { session_second_factor: true } } });

        await expect(mfaApi.confirmSessionWithPasskey()).resolves.toBe(true);

        const pk = get.mock.calls[0][0].publicKey;
        expect(new Uint8Array(pk.challenge)).toEqual(new Uint8Array([1, 2, 3]));
        expect(new Uint8Array(pk.allowCredentials[0].id)).toEqual(new Uint8Array([4, 5, 6]));
        expect(mock.post.mock.calls[0][0]).toBe('/api/v1/auth/webauthn/reauth/begin');
        expect(mock.post.mock.calls[1][0]).toBe('/api/v1/auth/webauthn/reauth/finish');
        const body = mock.post.mock.calls[1][1];
        expect(body.webauthn_session).toBe('sess');
        expect(body.credential.rawId).toBe('BAUG');
        expect(body.credential.response.signature).toBe('Aw');
    });

    it('maps a dismissed prompt to a cancelled error and never calls finish', async () => {
        setCredentials(vi.fn().mockRejectedValue(Object.assign(new Error('x'), { name: 'NotAllowedError' })));
        mock.post.mockResolvedValueOnce(begin);
        await expect(mfaApi.confirmSessionWithPasskey()).rejects.toMatchObject({ kind: 'cancelled' });
        expect(mock.post).toHaveBeenCalledTimes(1);
    });

    it('reports an unavailable authenticator without a browser prompt', async () => {
        vi.stubGlobal('PublicKeyCredential', undefined);
        mock.post.mockResolvedValueOnce(begin);
        await expect(mfaApi.confirmSessionWithPasskey()).rejects.toMatchObject({ kind: 'unavailable' });
    });
});

describe('mfaApi.secondFactors', () => {
    it('reports an authenticator app by recovery-code total and a passkey by the list', async () => {
        mock.get
            .mockResolvedValueOnce({ data: { data: { total: 0 } } })
            .mockResolvedValueOnce({ data: { data: [{ id: 1 }] } });
        await expect(mfaApi.secondFactors()).resolves.toEqual({ totp: false, passkey: true });
    });

    it('never hides the code field when the status lookup fails', async () => {
        mock.get.mockRejectedValueOnce(new Error('503')).mockRejectedValueOnce(new Error('503'));
        await expect(mfaApi.secondFactors()).resolves.toEqual({ totp: true, passkey: false });
    });
});
