// Browser-side half of the web-SSO token contract (WEB-SSO-PROXY-TAILS-1). The router-level
// test proves /auth/setup/<token> is not a route; this one proves the two pages that receive a
// bearer value in the URL fragment (/setup#<token>, /auth/sso/complete#...) never let it into
// the URL, location.href, history state, a navigation target or a logged string once they have
// loaded. The fragment is never sent to a proxy, so the only places left for the value to leak
// are the ones asserted here.
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '../../../test/test-utils';
import { SetupPage } from '../SetupPage';
import { SSOCompletePage } from '../SSOCompletePage';

const SETUP_TOKEN = 'kx_setup_TOKEN-MARKER-7f3a9c';
const SSO_MARKER = 'SSO-MARKER-91be27';

const describeMock = vi.fn();
const consumeMock = vi.fn();
const completeSetupMock = vi.fn();
const completeSSOLoginMock = vi.fn();
const navigateMock = vi.fn();

vi.mock('../../../services/setup', () => ({
    setupService: {
        describe: (...args: unknown[]) => describeMock(...args),
        consume: (...args: unknown[]) => consumeMock(...args),
    },
}));

vi.mock('../../../store/authStore', () => ({
    useAuthStore: (selector: (s: { completeSetup: unknown; completeSSOLogin: unknown }) => unknown) =>
        selector({ completeSetup: completeSetupMock, completeSSOLogin: completeSSOLoginMock }),
}));

vi.mock('react-router', async (importOriginal) => {
    const actual = await importOriginal<typeof import('react-router')>();
    return { ...actual, useNavigate: () => navigateMock };
});

const CONSOLE_CHANNELS = ['log', 'info', 'warn', 'error', 'debug'] as const;
type Spy = ReturnType<typeof vi.spyOn>;
let consoleSpies: Spy[] = [];
let historySpies: Spy[] = [];

// Everything a page wrote to console, flattened to one searchable string (Error objects included).
function logged(): string {
    return consoleSpies
        .flatMap((s) => s.mock.calls)
        .flat()
        .map((a) => (a instanceof Error ? `${a.message}\n${a.stack ?? ''}` : typeof a === 'string' ? a : safeJson(a)))
        .join('\n');
}

function safeJson(v: unknown): string {
    try {
        return JSON.stringify(v) ?? String(v);
    } catch {
        return String(v);
    }
}

// Every URL the page handed to history.replaceState / pushState, plus the state objects.
function historyWrites(): string {
    return historySpies
        .flatMap((s) => s.mock.calls)
        .map((c) => `${safeJson(c[0])} ${String(c[2] ?? '')}`)
        .join('\n');
}

function navigations(): string {
    return navigateMock.mock.calls.map((c) => safeJson(c)).join('\n');
}

function expectNoLeak(marker: string) {
    expect(window.location.href, 'location.href').not.toContain(marker);
    expect(window.location.pathname, 'location.pathname').not.toContain(marker);
    expect(window.location.search, 'location.search').not.toContain(marker);
    expect(window.location.hash, 'location.hash').not.toContain(marker);
    expect(safeJson(window.history.state), 'history.state').not.toContain(marker);
    expect(historyWrites(), 'history.replaceState/pushState arguments').not.toContain(marker);
    expect(navigations(), 'navigate() targets').not.toContain(marker);
    expect(logged(), 'console output').not.toContain(marker);
    expect(document.title, 'document.title').not.toContain(marker);
}

beforeEach(() => {
    describeMock.mockReset();
    consumeMock.mockReset();
    completeSetupMock.mockReset();
    completeSSOLoginMock.mockReset().mockResolvedValue(undefined);
    navigateMock.mockReset();
    consoleSpies = CONSOLE_CHANNELS.map((c) => vi.spyOn(console, c).mockImplementation(() => {}));
    historySpies = [vi.spyOn(window.history, 'replaceState'), vi.spyOn(window.history, 'pushState')];
});

afterEach(() => {
    for (const s of [...consoleSpies, ...historySpies]) s.mockRestore();
    window.history.replaceState(null, '', '/');
});

describe('setup page: the token never lands in the URL or a log line after load', () => {
    const open = () => {
        window.history.replaceState(null, '', `/setup#${SETUP_TOKEN}`);
        // The helper above ran before the spies' call counting matters: forget it, it is the test's own arrival.
        historySpies.forEach((s) => s.mockClear());
        return render(<SetupPage />);
    };

    it('valid link: describe gets the token in its argument only', async () => {
        describeMock.mockResolvedValue({ purpose: 'account_setup', email: 'new@acme.io' });
        open();

        await waitFor(() => expect(describeMock).toHaveBeenCalledWith(SETUP_TOKEN));
        await waitFor(() => expect(screen.getByLabelText('New password')).toBeInTheDocument());
        expectNoLeak(SETUP_TOKEN);
        expect(document.body.innerHTML).not.toContain(SETUP_TOKEN);
    });

    it('dead link: the error path does not echo the token', async () => {
        describeMock.mockRejectedValue(new Error('This setup link is no longer valid'));
        open();

        await waitFor(() => expect(screen.getByText(/can.t be used/i)).toBeInTheDocument());
        expectNoLeak(SETUP_TOKEN);
        expect(document.body.innerHTML).not.toContain(SETUP_TOKEN);
    });

    it('consume: the token goes to the service call, the redirect and the session hand-off carry none of it', async () => {
        describeMock.mockResolvedValue({ purpose: 'account_setup', email: 'new@acme.io' });
        consumeMock.mockResolvedValue({
            token: 'sess-xyz',
            user_id: 1,
            username: 'dana',
            email: 'new@acme.io',
            expires_at: '2026-06-06T00:00:00Z',
        });
        open();

        await waitFor(() => expect(screen.getByLabelText('New password')).toBeInTheDocument());
        fireEvent.change(screen.getByLabelText('New password'), { target: { value: 'Str0ng!Passw0rd-2026' } });
        fireEvent.change(screen.getByLabelText('Confirm password'), { target: { value: 'Str0ng!Passw0rd-2026' } });
        fireEvent.click(screen.getByRole('button', { name: /set password and continue/i }));

        await waitFor(() => expect(consumeMock).toHaveBeenCalledWith(SETUP_TOKEN, 'Str0ng!Passw0rd-2026'));
        await waitFor(() => expect(navigateMock).toHaveBeenCalled());
        expectNoLeak(SETUP_TOKEN);
        // the chosen password is no more a URL or log value than the token is
        expect(navigations() + historyWrites() + logged()).not.toContain('Str0ng!Passw0rd-2026');
    });
});

describe('SSO complete page: nothing from the fragment survives in the URL or a log line', () => {
    it('success: the fragment is scrubbed and the return target carries none of it', async () => {
        window.history.replaceState(null, '', `/auth/sso/complete#expires_at=2026-12-31T00:00:00Z&x=${SSO_MARKER}`);
        historySpies.forEach((s) => s.mockClear());
        render(<SSOCompletePage />);

        await waitFor(() => expect(navigateMock).toHaveBeenCalledWith('/', { replace: true }));
        expect(window.location.hash).toBe('');
        expectNoLeak(SSO_MARKER);
    });

    it('login failure: the generic error is forwarded, not the fragment', async () => {
        completeSSOLoginMock.mockRejectedValue(new Error('session refused'));
        window.history.replaceState(null, '', `/auth/sso/complete#expires_at=2026-12-31T00:00:00Z&x=${SSO_MARKER}`);
        historySpies.forEach((s) => s.mockClear());
        render(<SSOCompletePage />);

        await waitFor(() =>
            expect(navigateMock).toHaveBeenCalledWith(expect.stringContaining('/login?sso_error='), { replace: true })
        );
        expect(navigations()).not.toContain(SSO_MARKER);
        expect(logged()).not.toContain(SSO_MARKER);
        expect(historyWrites()).not.toContain(SSO_MARKER);
    });

    it('error fragment: attacker text in it is not forwarded or logged', async () => {
        window.history.replaceState(null, '', `/auth/sso/complete#error=${SSO_MARKER}`);
        historySpies.forEach((s) => s.mockClear());
        render(<SSOCompletePage />);

        await waitFor(() => expect(navigateMock).toHaveBeenCalled());
        expect(completeSSOLoginMock).not.toHaveBeenCalled();
        expect(navigations()).not.toContain(SSO_MARKER);
        expect(logged()).not.toContain(SSO_MARKER);
        expect(historyWrites()).not.toContain(SSO_MARKER);
    });
});

describe('the leak check itself', () => {
    it('goes red when the marker is in the URL, in history arguments or in a console line', () => {
        window.history.replaceState(null, '', `/setup#${SETUP_TOKEN}`);
        expect(() => expectNoLeak(SETUP_TOKEN)).toThrow();
        window.history.replaceState(null, '', '/setup');
        historySpies.forEach((s) => s.mockClear());
        expect(() => expectNoLeak(SETUP_TOKEN)).not.toThrow();
        console.warn(`failed for ${SETUP_TOKEN}`);
        expect(() => expectNoLeak(SETUP_TOKEN)).toThrow();
    });
});
