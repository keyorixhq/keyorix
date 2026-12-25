import React, { useState } from 'react';
import { Link } from 'react-router';
import { mfaApi } from '../../services/mfa';
import { apiErrorMessage, MFA_ENROLMENT_URL } from '../../services/client';
import { Button } from '../../components/ui/Button';
import { Input } from '../../components/ui/Input';

// ProjectMfaConfirm answers a ProjectMFARequired refusal (ADR-135 D2): the session has
// no second factor (an SSO sign-in, or an enrolment made after signing in), so the user
// confirms an authenticator code for this session, or enrols one first. A passkey also
// confirms on the server (WebAuthn re-authentication), but this app has no passkey
// ceremony yet, so only the code is offered here.
export const ProjectMfaConfirm: React.FC<{ onConfirmed: () => void }> = ({ onConfirmed }) => {
    const [code, setCode] = useState('');
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState('');
    const [notEnrolled, setNotEnrolled] = useState(false);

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

    return (
        <div role="alert" className="rounded-lg px-4 py-3 text-sm" style={{ backgroundColor: 'var(--warning-subtle)' }}>
            <p className="font-medium" style={{ color: 'var(--warning)' }}>
                This project requires multi-factor authentication
            </p>
            <p className="mt-1" style={{ color: 'var(--text-secondary)' }}>
                Confirm a code from your authenticator app for this session, or{' '}
                <Link to={MFA_ENROLMENT_URL} className="underline">
                    enrol one first
                </Link>{' '}
                if you have none.
            </p>
            {!notEnrolled && (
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
