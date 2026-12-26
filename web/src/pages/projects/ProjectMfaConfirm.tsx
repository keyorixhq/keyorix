import React, { useEffect, useState } from 'react';
import { Link } from 'react-router';
import { mfaApi, PasskeyCeremonyError } from '../../services/mfa';
import { apiErrorMessage, MFA_ENROLMENT_URL } from '../../services/client';
import { Button } from '../../components/ui/Button';
import { Input } from '../../components/ui/Input';

// ProjectMfaConfirm answers a ProjectMFARequired refusal (ADR-135 D2): the session has
// no second factor (an SSO sign-in, or an enrolment made after signing in), so the user
// confirms a second factor for this session, or enrols one first. Which ways in are
// offered follows what the account holds: an authenticator code field when it has an
// authenticator app, a passkey button when it has a passkey, both when it has both.
export const ProjectMfaConfirm: React.FC<{ onConfirmed: () => void }> = ({ onConfirmed }) => {
    const [code, setCode] = useState('');
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState('');
    const [notEnrolled, setNotEnrolled] = useState(false);
    // null until the lookup answers; a failed lookup falls back to the code field alone
    // (what this form offered before passkeys), so the form is never left empty.
    const [factors, setFactors] = useState<{ totp: boolean; passkey: boolean } | null>(null);

    useEffect(() => {
        let live = true;
        mfaApi
            .secondFactors()
            .then((f) => live && setFactors(f))
            .catch(() => live && setFactors({ totp: true, passkey: false }));
        return () => {
            live = false;
        };
    }, []);

    // With no factor found either way the server has the last word (SecondFactorNotEnrolled).
    const showCode = factors !== null && (factors.totp || !factors.passkey);
    const showPasskey = factors?.passkey ?? false;

    const submit = async (e: React.FormEvent) => {
        e.preventDefault();
        setBusy(true);
        setError('');
        try {
            if (await mfaApi.confirmSessionSecondFactor(code.trim())) {
                onConfirmed();
                return;
            }
            setError('That code was not accepted for this session. Use a code from your authenticator app.');
        } catch (err) {
            const data = (err as { response?: { data?: { error?: string } } }).response?.data;
            if (data?.error === 'SecondFactorNotEnrolled') setNotEnrolled(true);
            setError(apiErrorMessage(err, 'The code was not accepted. Try again.'));
        } finally {
            setBusy(false);
        }
    };

    const usePasskey = async () => {
        setBusy(true);
        setError('');
        try {
            if (await mfaApi.confirmSessionWithPasskey()) {
                onConfirmed();
                return;
            }
            setError('That passkey was not accepted for this session. Try again.');
        } catch (err) {
            // Browser-side failures carry fixed text; a server refusal shows the server's
            // own message. Neither contains the credential id or the challenge.
            setError(
                err instanceof PasskeyCeremonyError
                    ? err.message
                    : apiErrorMessage(err, 'The passkey was not accepted. Try again.')
            );
        } finally {
            setBusy(false);
        }
    };

    return (
        <div role="alert" className="rounded-lg px-4 py-3 text-sm" style={{ backgroundColor: 'var(--warning-subtle)' }}>
            <p className="font-medium" style={{ color: 'var(--warning)' }}>
                This project requires multi-factor authentication
            </p>
            <p className="mt-1" style={{ color: 'var(--text-secondary)' }}>
                Confirm a second factor for this session, or{' '}
                <Link to={MFA_ENROLMENT_URL} className="underline">
                    enrol one first
                </Link>{' '}
                if you have none.
            </p>
            {showPasskey && !notEnrolled && (
                <div className="mt-3">
                    <Button type="button" size="sm" onClick={usePasskey} disabled={busy}>
                        Use a passkey
                    </Button>
                </div>
            )}
            {showCode && !notEnrolled && (
                <form onSubmit={submit} className="mt-3 flex items-end gap-2">
                    <Input
                        label="Authenticator code"
                        inputMode="numeric"
                        autoComplete="one-time-code"
                        value={code}
                        onChange={(e) => setCode(e.target.value)}
                    />
                    <Button type="submit" size="sm" disabled={busy || code.trim() === ''}>
                        Confirm
                    </Button>
                </form>
            )}
            {error && (
                <p className="mt-2" style={{ color: 'var(--error)' }}>
                    {error}
                </p>
            )}
        </div>
    );
};
