import type { AxiosRequestConfig } from 'axios';
import { apiClient } from './client';

// Self-service TOTP MFA API (Profile → Security). All endpoints are scoped to the
// authenticated user — see the Go backend's /api/v1/auth/mfa/* routes.

export interface MfaEnrollment {
    otpauth_uri: string;
    secret: string;
}

export interface RecoveryCodesStatus {
    remaining: number;
    total: number;
}

// MfaReauthProof is what the security-factor-change endpoints accept from this UI:
// a current authenticator code, and nothing else. See disable() below.
export interface MfaReauthProof {
    code: string;
}

// PasskeyCeremonyError is a browser-side passkey failure that never reached the server:
// the user dismissed or timed out the prompt ('cancelled'), or this browser/device has
// nothing to answer it with ('unavailable'). A server refusal is an ordinary axios error.
// The message is fixed text: it never carries the credential id, challenge or session.
export class PasskeyCeremonyError extends Error {
    constructor(
        readonly kind: 'cancelled' | 'unavailable' | 'failed',
        message: string
    ) {
        super(message);
        this.name = 'PasskeyCeremonyError';
    }
}

const fromBase64Url = (s: string): ArrayBuffer => {
    const b64 = s.replace(/-/g, '+').replace(/_/g, '/');
    const bin = atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
};

const toBase64Url = (buf: ArrayBuffer | null | undefined): string | undefined => {
    if (!buf) return undefined;
    let bin = '';
    for (const b of new Uint8Array(buf)) bin += String.fromCharCode(b);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};

interface WireRequestOptions {
    challenge: string;
    allowCredentials?: { id: string; type: PublicKeyCredentialType; transports?: AuthenticatorTransport[] }[];
    [k: string]: unknown;
}

// getPasskeyAssertion runs navigator.credentials.get for the server's request options and
// returns the assertion in the JSON shape the finish endpoint parses.
const getPasskeyAssertion = async (options: WireRequestOptions): Promise<Record<string, unknown>> => {
    if (typeof window === 'undefined' || !window.PublicKeyCredential || !navigator.credentials?.get) {
        throw new PasskeyCeremonyError('unavailable', 'This browser cannot use a passkey.');
    }
    const publicKey = {
        ...options,
        challenge: fromBase64Url(options.challenge),
        allowCredentials: options.allowCredentials?.map((c) => ({ ...c, id: fromBase64Url(c.id) })),
    } as PublicKeyCredentialRequestOptions;
    let cred: Credential | null;
    try {
        cred = await navigator.credentials.get({ publicKey });
    } catch (err) {
        const name = (err as { name?: string } | null)?.name;
        // NotAllowedError is what browsers raise for both "user dismissed the prompt" and
        // "the prompt timed out"; they are deliberately not told apart.
        if (name === 'NotAllowedError' || name === 'AbortError') {
            throw new PasskeyCeremonyError('cancelled', 'The passkey prompt was cancelled or timed out.');
        }
        if (name === 'NotSupportedError' || name === 'InvalidStateError' || name === 'SecurityError') {
            throw new PasskeyCeremonyError('unavailable', 'No passkey is available on this device.');
        }
        throw new PasskeyCeremonyError('failed', 'The passkey could not be used.');
    }
    const pk = cred as PublicKeyCredential | null;
    const r = pk?.response as AuthenticatorAssertionResponse | undefined;
    if (!pk || !r) throw new PasskeyCeremonyError('failed', 'The passkey could not be used.');
    return {
        id: pk.id,
        rawId: toBase64Url(pk.rawId),
        type: pk.type,
        response: {
            authenticatorData: toBase64Url(r.authenticatorData),
            clientDataJSON: toBase64Url(r.clientDataJSON),
            signature: toBase64Url(r.signature),
            userHandle: toBase64Url(r.userHandle),
        },
        clientExtensionResults: pk.getClientExtensionResults?.() ?? {},
    };
};

export const mfaApi = {
    // Begin enrolment: returns the otpauth:// URI (for a QR) and the base32 secret.
    async enroll(): Promise<MfaEnrollment> {
        const response = await apiClient.post('/api/v1/auth/mfa/enroll', {});
        return response.data.data as MfaEnrollment;
    },

    // Confirm enrolment with a TOTP code; returns the one-time recovery codes.
    // Requires the account password too (#2441): server/http/handlers/mfa.go's
    // ActivateMFA re-authenticates the caller via requireReauth, which falls
    // through to the password-compare branch during enrolment (MFAEnabled is
    // still false at this point, so its TOTP-step-up branch never applies) —
    // the code alone proves control of the just-generated pending secret, not
    // that this is really the account holder.
    async activate(code: string, password: string): Promise<string[]> {
        const response = await apiClient.post('/api/v1/auth/mfa/activate', { code, password });
        return (response.data.data?.recovery_codes ?? []) as string[];
    },

    // Disable MFA after re-auth with a CURRENT authenticator code.
    //
    // #2738: the proof type is deliberately code-only. The endpoint also reads a
    // `password` field, but internal/core's requireReauth refuses the password alone
    // once a second factor is enrolled, and its password-accepting branch
    // additionally requires a live MFAStepUpPurposeReauth grant that no web login
    // flow mints — so a password submitted from this UI is always refused. Typing it
    // isn't representable here, which is what the old "code or password" label
    // invited and what made the dialog look broken.
    async disable(proof: MfaReauthProof): Promise<void> {
        await apiClient.post('/api/v1/auth/mfa/disable', proof);
    },

    // How many recovery codes remain unused (total 0 ⇒ MFA not enabled).
    async recoveryCodesStatus(): Promise<RecoveryCodesStatus> {
        const response = await apiClient.get('/api/v1/auth/mfa/recovery-codes');
        return response.data.data as RecoveryCodesStatus;
    },

    // Replace all recovery codes after re-auth with a current authenticator code;
    // returns the new one-time codes. Same code-only proof as disable() — see there.
    async regenerateRecoveryCodes(proof: MfaReauthProof): Promise<string[]> {
        const response = await apiClient.post('/api/v1/auth/mfa/recovery-codes/regenerate', proof);
        return (response.data.data?.recovery_codes ?? []) as string[];
    },

    // ADR-135 D2: confirm an authenticator code for THIS session, so a project that
    // requires MFA admits it (an SSO session has no second factor of its own). Returns
    // whether the server marked the session. A wrong code answers 401: _retry stops the
    // client from treating it as an expired session (refresh, retry, log out).
    async confirmSessionSecondFactor(code: string): Promise<boolean> {
        const response = await apiClient.post('/api/v1/auth/mfa/stepup', { code }, {
            _retry: true,
        } as AxiosRequestConfig);
        return Boolean(response.data.data?.session_second_factor);
    },

    // Which second factors the account holds, so the step-up form offers only what can
    // work. A failed lookup never hides a way in: an unreadable authenticator-app status
    // counts as "has one" (the server still decides), an unreadable passkey list as none.
    async secondFactors(): Promise<{ totp: boolean; passkey: boolean }> {
        const [codes, keys] = await Promise.allSettled([
            apiClient.get('/api/v1/auth/mfa/recovery-codes'),
            apiClient.get('/api/v1/auth/webauthn/credentials'),
        ]);
        const total = codes.status === 'fulfilled' ? Number(codes.value.data.data?.total ?? 0) : 1;
        const list = keys.status === 'fulfilled' ? keys.value.data.data : [];
        return { totp: total > 0, passkey: Array.isArray(list) && list.length > 0 };
    },

    // The passkey twin of confirmSessionSecondFactor: begin, navigator.credentials.get,
    // finish (POST /auth/webauthn/reauth/{begin,finish}). Resolves to whether the server
    // marked the session. Browser-side failures reject with PasskeyCeremonyError; a
    // server refusal (wrong credential, expired challenge) is the axios error.
    async confirmSessionWithPasskey(): Promise<boolean> {
        const cfg = { _retry: true } as AxiosRequestConfig;
        const begin = await apiClient.post('/api/v1/auth/webauthn/reauth/begin', {}, cfg);
        const { publicKey: assertion, webauthn_session } = begin.data.data as {
            publicKey: { publicKey: WireRequestOptions };
            webauthn_session: string;
        };
        const credential = await getPasskeyAssertion(assertion.publicKey);
        const response = await apiClient.post(
            '/api/v1/auth/webauthn/reauth/finish',
            { webauthn_session, credential },
            cfg
        );
        return Boolean(response.data.data?.session_second_factor);
    },
};
