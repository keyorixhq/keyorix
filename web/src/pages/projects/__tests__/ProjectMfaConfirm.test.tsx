import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { AxiosError, AxiosHeaders } from 'axios';
import { ProjectMfaConfirm } from '../ProjectMfaConfirm';

const confirmMock = vi.fn();
const passkeyMock = vi.fn();
const factorsMock = vi.fn();
vi.mock('../../../services/mfa', async () => {
    class PasskeyCeremonyError extends Error {
        constructor(
            readonly kind: string,
            message: string
        ) {
            super(message);
        }
    }
    return {
        PasskeyCeremonyError,
        mfaApi: {
            confirmSessionSecondFactor: (code: string) => confirmMock(code),
            confirmSessionWithPasskey: () => passkeyMock(),
            secondFactors: () => factorsMock(),
        },
    };
});
import { PasskeyCeremonyError } from '../../../services/mfa';

const refusal = (status: number, data: unknown) =>
    new AxiosError('Request failed', 'ERR', undefined, undefined, {
        status,
        statusText: '',
        headers: {},
        config: { headers: new AxiosHeaders() },
        data,
    });

const renderIt = (onConfirmed = vi.fn()) => {
    render(
        <MemoryRouter>
            <ProjectMfaConfirm onConfirmed={onConfirmed} />
        </MemoryRouter>
    );
    return onConfirmed;
};

const codeField = () => screen.findByLabelText('Authenticator code');
const passkeyButton = () => screen.findByRole('button', { name: 'Use a passkey' });

const submit = async (code: string) => {
    fireEvent.change(await codeField(), { target: { value: code } });
    fireEvent.click(screen.getByRole('button', { name: 'Confirm' }));
};

describe('ProjectMfaConfirm', () => {
    beforeEach(() => {
        confirmMock.mockReset();
        passkeyMock.mockReset();
        factorsMock.mockReset();
        factorsMock.mockResolvedValue({ totp: true, passkey: false });
    });

    it('names both ways in: confirm for this session, or enrol first', async () => {
        renderIt();
        await codeField();
        expect(screen.getByText('This project requires multi-factor authentication')).toBeInTheDocument();
        expect(screen.getByRole('link', { name: 'enrol one first' })).toHaveAttribute(
            'href',
            expect.stringContaining('mfa=required')
        );
    });

    it('reloads the view once the server marked the session', async () => {
        confirmMock.mockResolvedValue(true);
        const onConfirmed = renderIt();
        await submit(' 123456 ');
        await waitFor(() => expect(onConfirmed).toHaveBeenCalledTimes(1));
        expect(confirmMock).toHaveBeenCalledWith('123456');
    });

    it('does not reload when the code opened only the step-up window (a recovery code)', async () => {
        confirmMock.mockResolvedValue(false);
        const onConfirmed = renderIt();
        await submit('ABCD-EFGH');
        expect(await screen.findByText(/not accepted for this session/)).toBeInTheDocument();
        expect(onConfirmed).not.toHaveBeenCalled();
    });

    it('shows the server reason for a wrong code and keeps the form', async () => {
        confirmMock.mockRejectedValue(refusal(401, { error: 'Unauthorized', message: 'Code not accepted' }));
        renderIt();
        await submit('000000');
        expect(await screen.findByText('Code not accepted')).toBeInTheDocument();
        expect(screen.getByLabelText('Authenticator code')).toBeInTheDocument();
    });

    it('with no factor enrolled, says to enrol and hides the code form', async () => {
        confirmMock.mockRejectedValue(
            refusal(403, {
                error: 'SecondFactorNotEnrolled',
                message: 'no authenticator app is enrolled on this account',
            })
        );
        renderIt();
        await submit('123456');
        expect(await screen.findByText(/no authenticator app is enrolled/)).toBeInTheDocument();
        expect(screen.queryByLabelText('Authenticator code')).not.toBeInTheDocument();
    });

    describe('passkey', () => {
        it('TOTP only: shows the code field and no passkey button', async () => {
            renderIt();
            await codeField();
            expect(screen.queryByRole('button', { name: 'Use a passkey' })).not.toBeInTheDocument();
        });

        it('passkey only: shows the passkey button and no code field', async () => {
            factorsMock.mockResolvedValue({ totp: false, passkey: true });
            renderIt();
            await passkeyButton();
            expect(screen.queryByLabelText('Authenticator code')).not.toBeInTheDocument();
        });

        it('both: shows the code field and the passkey button', async () => {
            factorsMock.mockResolvedValue({ totp: true, passkey: true });
            renderIt();
            await passkeyButton();
            expect(screen.getByLabelText('Authenticator code')).toBeInTheDocument();
        });

        it('a passkey the server accepts reloads the view', async () => {
            factorsMock.mockResolvedValue({ totp: false, passkey: true });
            passkeyMock.mockResolvedValue(true);
            const onConfirmed = renderIt();
            fireEvent.click(await passkeyButton());
            await waitFor(() => expect(onConfirmed).toHaveBeenCalledTimes(1));
        });

        it('cancelling the browser prompt says so and leaves the form usable', async () => {
            factorsMock.mockResolvedValue({ totp: true, passkey: true });
            passkeyMock.mockRejectedValueOnce(
                new PasskeyCeremonyError('cancelled', 'The passkey prompt was cancelled or timed out.')
            );
            const onConfirmed = renderIt();
            fireEvent.click(await passkeyButton());
            expect(await screen.findByText(/cancelled or timed out/)).toBeInTheDocument();
            expect(onConfirmed).not.toHaveBeenCalled();
            // Usable again: the button is enabled and a second attempt reaches the service.
            passkeyMock.mockResolvedValueOnce(true);
            fireEvent.click(screen.getByRole('button', { name: 'Use a passkey' }));
            await waitFor(() => expect(onConfirmed).toHaveBeenCalledTimes(1));
            expect(passkeyMock).toHaveBeenCalledTimes(2);
        });

        it('no authenticator available says so and leaves the form usable', async () => {
            factorsMock.mockResolvedValue({ totp: false, passkey: true });
            passkeyMock.mockRejectedValue(
                new PasskeyCeremonyError('unavailable', 'No passkey is available on this device.')
            );
            renderIt();
            fireEvent.click(await passkeyButton());
            expect(await screen.findByText(/No passkey is available/)).toBeInTheDocument();
            expect(screen.getByRole('button', { name: 'Use a passkey' })).toBeEnabled();
        });

        it('a server refusal shows its message, no credential id, and leaves the form usable', async () => {
            factorsMock.mockResolvedValue({ totp: false, passkey: true });
            passkeyMock.mockRejectedValue(refusal(400, { error: 'Error', message: 'invalid or expired challenge' }));
            renderIt();
            fireEvent.click(await passkeyButton());
            expect(await screen.findByText('invalid or expired challenge')).toBeInTheDocument();
            expect(document.body.textContent).not.toMatch(/credential/i);
            expect(screen.getByRole('button', { name: 'Use a passkey' })).toBeEnabled();
        });

        it('a failed factor lookup falls back to the code field', async () => {
            factorsMock.mockRejectedValue(new Error('network'));
            renderIt();
            await codeField();
            expect(screen.queryByRole('button', { name: 'Use a passkey' })).not.toBeInTheDocument();
        });
    });
});
