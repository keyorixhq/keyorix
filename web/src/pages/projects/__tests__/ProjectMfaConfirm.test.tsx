import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { AxiosError, AxiosHeaders } from 'axios';
import { ProjectMfaConfirm } from '../ProjectMfaConfirm';

const confirmMock = vi.fn();
vi.mock('../../../services/mfa', () => ({
    mfaApi: { confirmSessionSecondFactor: (code: string) => confirmMock(code) },
}));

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

const submit = (code: string) => {
    fireEvent.change(screen.getByLabelText('Authenticator code'), { target: { value: code } });
    fireEvent.click(screen.getByRole('button', { name: 'Confirm' }));
};

describe('ProjectMfaConfirm', () => {
    beforeEach(() => {
        confirmMock.mockReset();
    });

    it('names both ways in: confirm for this session, or enrol first', () => {
        renderIt();
        expect(screen.getByText('This project requires multi-factor authentication')).toBeInTheDocument();
        expect(screen.getByRole('link', { name: 'enrol one first' })).toHaveAttribute(
            'href',
            expect.stringContaining('mfa=required')
        );
    });

    it('reloads the view once the server marked the session', async () => {
        confirmMock.mockResolvedValue(true);
        const onConfirmed = renderIt();
        submit(' 123456 ');
        await waitFor(() => expect(onConfirmed).toHaveBeenCalledTimes(1));
        expect(confirmMock).toHaveBeenCalledWith('123456');
    });

    it('does not reload when the code opened only the step-up window (a recovery code)', async () => {
        confirmMock.mockResolvedValue(false);
        const onConfirmed = renderIt();
        submit('ABCD-EFGH');
        expect(await screen.findByText(/not accepted for this session/)).toBeInTheDocument();
        expect(onConfirmed).not.toHaveBeenCalled();
    });

    it('shows the server reason for a wrong code and keeps the form', async () => {
        confirmMock.mockRejectedValue(refusal(401, { error: 'Unauthorized', message: 'Code not accepted' }));
        renderIt();
        submit('000000');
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
        submit('123456');
        expect(await screen.findByText(/no authenticator app is enrolled/)).toBeInTheDocument();
        expect(screen.queryByLabelText('Authenticator code')).not.toBeInTheDocument();
    });
});
