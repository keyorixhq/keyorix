import { describe, it, expect, vi } from 'vitest';
import { render, screen, fireEvent, waitFor, act } from '../../../test/test-utils';
import { SdksPage } from '../SdksPage';

describe('SdksPage', () => {
    it('renders the page heading and intro copy', () => {
        render(<SdksPage />);
        expect(screen.getByRole('heading', { level: 1, name: 'SDKs & CLI' })).toBeInTheDocument();
    });

    it('renders the CLI install and login commands', () => {
        render(<SdksPage />);
        expect(
            screen.getByText('curl -L https://raw.githubusercontent.com/keyorixhq/keyorix/main/install.sh | sh')
        ).toBeInTheDocument();
        expect(
            screen.getByText('keyorix login --server https://your-server:8080 --username admin')
        ).toBeInTheDocument();
        expect(
            screen.getByText(/keyorix secret create --name db-password --from-file \.\/db-password\.txt/)
        ).toBeInTheDocument();
    });

    it('links the Personal Access Token callout to the Profile page', () => {
        render(<SdksPage />);
        expect(screen.getByRole('link', { name: 'Personal Access Token' })).toHaveAttribute('href', '/profile');
    });

    it('renders install commands and usage snippets for Go, Python, Node.js and Java', () => {
        render(<SdksPage />);
        expect(screen.getByText('go get github.com/keyorixhq/keyorix-sdks/go')).toBeInTheDocument();
        expect(screen.getByText('pip install keyorix')).toBeInTheDocument();
        expect(screen.getByText(/npm install \.\/keyorixhq-sdk-\*\.tgz/)).toBeInTheDocument();
        expect(screen.getByText(/mvn -f keyorix-sdks\/java install -DskipTests/)).toBeInTheDocument();
        expect(screen.getByText(/client\.GetSecretIn\(/)).toBeInTheDocument();
        expect(screen.getByText(/client\.get_secret_in\(/)).toBeInTheDocument();
        expect(screen.getAllByText(/client\.getSecretIn\(/)).toHaveLength(2);
    });

    it('links the machine identity steps, the SDK repository and the SDK guide', () => {
        render(<SdksPage />);
        expect(screen.getByRole('link', { name: 'your project' })).toHaveAttribute('href', '/projects');
        expect(screen.getByRole('link', { name: 'keyorix-sdks' })).toHaveAttribute(
            'href',
            'https://github.com/keyorixhq/keyorix-sdks'
        );
        expect(screen.getByRole('link', { name: 'SDK guide' })).toHaveAttribute(
            'href',
            'https://github.com/keyorixhq/keyorix/blob/main/docs/sdks.md'
        );
    });

    it('links to the live Swagger/OpenAPI reference', () => {
        render(<SdksPage />);
        const link = screen.getByRole('link', { name: '/swagger' });
        expect(link).toHaveAttribute('href', '/swagger');
        expect(link).toHaveAttribute('target', '_blank');
    });

    it('copies a code block to the clipboard when its copy button is clicked', async () => {
        const writeText = vi.fn().mockResolvedValue(undefined);
        Object.assign(navigator, { clipboard: { writeText } });

        render(<SdksPage />);
        const copyButtons = screen.getAllByRole('button', { name: 'Copy to clipboard' });
        fireEvent.click(copyButtons[0]!);

        await waitFor(() => expect(writeText).toHaveBeenCalled());
    });

    it('reverts the copy icon back to clipboard once the copied indicator times out', async () => {
        const writeText = vi.fn().mockResolvedValue(undefined);
        Object.assign(navigator, { clipboard: { writeText } });

        // Fake timers must be active before the click so the 1500ms reset
        // timer it schedules is itself a fake timer.
        vi.useFakeTimers();
        try {
            render(<SdksPage />);
            const copyButton = screen.getAllByRole('button', { name: 'Copy to clipboard' })[0]!;
            const before = copyButton.innerHTML;
            fireEvent.click(copyButton);

            // copyToClipboard awaits navigator.clipboard.writeText (an already-
            // resolved mock) before flipping the icon; flush that microtask.
            await act(async () => {
                await vi.advanceTimersByTimeAsync(0);
            });
            expect(writeText).toHaveBeenCalled();
            expect(copyButton.innerHTML).not.toBe(before);

            await act(async () => {
                await vi.advanceTimersByTimeAsync(1500);
            });
            expect(copyButton.innerHTML).toBe(before);
        } finally {
            vi.useRealTimers();
        }
    });
});
