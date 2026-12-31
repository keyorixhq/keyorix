import { describe, expect, it } from 'vitest';
import { knownSSOError, ssoErrorBanner, SSO_GENERIC_ERROR } from '../ssoError';

const HOSTILE = 'Your account is locked. Call +1 555 0100 to unlock it';

describe('knownSSOError', () => {
    it.each(['access_denied', 'login state expired', 'no Keyorix account matches this SSO identity'])(
        'keeps the known reason %j',
        (reason) => {
            expect(knownSSOError(reason)).toBe(reason);
        }
    );

    it('keeps the sentence for a sign-in finished in another browser (server/http/handlers/sso_binding.go)', () => {
        const notThisBrowser = 'This sign-in was not started in this browser. Start it again from the login page.';
        expect(knownSSOError(notThisBrowser)).toBe(notThisBrowser);
        expect(ssoErrorBanner(notThisBrowser)).toBe(`${SSO_GENERIC_ERROR}: ${notThisBrowser}`);
    });

    it.each([HOSTILE, '<img src=x onerror=alert(1)>', 'ACCESS_DENIED', ' access_denied', 'access_denied ', ''])(
        'replaces the unknown text %j with the generic sentence',
        (text) => {
            expect(knownSSOError(text)).toBe(SSO_GENERIC_ERROR);
        }
    );

    it('replaces a missing value with the generic sentence', () => {
        expect(knownSSOError(null)).toBe(SSO_GENERIC_ERROR);
        expect(knownSSOError(undefined)).toBe(SSO_GENERIC_ERROR);
    });
});

describe('ssoErrorBanner', () => {
    it('prefixes a known reason', () => {
        expect(ssoErrorBanner('access_denied')).toBe('SSO sign-in failed: access_denied');
    });

    it('shows only the generic sentence for the generic value, without repeating it', () => {
        expect(ssoErrorBanner(SSO_GENERIC_ERROR)).toBe('SSO sign-in failed');
    });

    it('never contains text from an unknown value', () => {
        expect(ssoErrorBanner(HOSTILE)).toBe('SSO sign-in failed');
    });
});
