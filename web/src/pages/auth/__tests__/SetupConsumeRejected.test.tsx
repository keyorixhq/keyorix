import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '../../../test/test-utils';
import { SetupPage } from '../SetupPage';

const describeMock = vi.fn();
const consumeMock = vi.fn();
const completeSetupMock = vi.fn();
const navigateMock = vi.fn();

vi.mock('../../../services/setup', () => ({
    setupService: {
        describe: (...args: unknown[]) => describeMock(...args),
        consume: (...args: unknown[]) => consumeMock(...args),
    },
}));

vi.mock('../../../store/authStore', () => ({
    useAuthStore: (selector: (s: { completeSetup: unknown }) => unknown) =>
        selector({ completeSetup: completeSetupMock }),
}));

vi.mock('react-router', async (importOriginal) => {
    const actual = await importOriginal<typeof import('react-router')>();
    return {
        ...actual,
        useNavigate: () => navigateMock,
    };
});

// The handler SetupPage hands to SetupForm sets the error and used to re-throw it; react-hook-form's
// handleSubmit does not catch that, so a rejected consume surfaced as an unhandled promise rejection.
const unhandled: unknown[] = [];
const onUnhandled = (reason: unknown) => {
    unhandled.push(reason);
};

const nextTasks = async () => {
    // Node raises 'unhandledRejection' after the microtask queue drains: give it two macrotasks.
    await new Promise((resolve) => setTimeout(resolve, 0));
    await new Promise((resolve) => setTimeout(resolve, 0));
};

beforeEach(() => {
    unhandled.length = 0;
    process.on('unhandledRejection', onUnhandled);
    describeMock.mockReset();
    consumeMock.mockReset();
    completeSetupMock.mockReset();
    navigateMock.mockReset();
    window.history.replaceState(null, '', '/setup#kx_setup_abc');
});

afterEach(() => {
    process.off('unhandledRejection', onUnhandled);
});

describe('SetupPage, consume rejected', () => {
    it('shows the server message, keeps the form usable and raises no unhandled rejection', async () => {
        describeMock.mockResolvedValue({ purpose: 'account_setup', email: 'new@acme.io' });
        consumeMock.mockRejectedValue(new Error('Password is too weak'));
        render(<SetupPage />);

        await waitFor(() => expect(screen.getByLabelText('New password')).toBeInTheDocument());
        fireEvent.change(screen.getByLabelText('New password'), { target: { value: 'Str0ng!Passw0rd-2026' } });
        fireEvent.change(screen.getByLabelText('Confirm password'), { target: { value: 'Str0ng!Passw0rd-2026' } });
        fireEvent.click(screen.getByRole('button', { name: /set password and continue/i }));

        await waitFor(() => expect(screen.getByText('Password is too weak')).toBeInTheDocument());
        await nextTasks();

        expect(unhandled).toEqual([]);
        expect(completeSetupMock).not.toHaveBeenCalled();
        expect(navigateMock).not.toHaveBeenCalled();
        // A policy rejection keeps the link usable: the form is still there for a retry.
        expect(screen.getByLabelText('New password')).toBeEnabled();
    });
});
