import { describe, it, expect, vi } from 'vitest';
import { render, screen } from '../../../test/test-utils';
import { McpPage } from '../McpPage';
import { KubernetesPage } from '../KubernetesPage';

const BASE = 'https://github.com/keyorixhq/keyorix/blob/main/docs/';

describe.each([
    ['MCP', McpPage, 'howto-enable-mcp.md', 'Enable the MCP server'],
    ['Kubernetes', KubernetesPage, 'howto-enable-k8s-operator.md', 'Enable the Kubernetes operator'],
])('%s page', (title, Page, howtoFile, linkName) => {
    it('shows a three-sentence description and links to the matching howto', () => {
        render(<Page />);
        expect(screen.getByRole('heading', { level: 1, name: title })).toBeInTheDocument();

        const description = screen.getByTestId('howto-description');
        // Sentences end in ". " or at the end of the text; identifiers such as "project/environment/name" hold no dots.
        expect((description.textContent ?? '').match(/\.(\s|$)/g)).toHaveLength(3);

        const link = screen.getByRole('link', { name: linkName });
        expect(link).toHaveAttribute('href', `${BASE}${howtoFile}`);
        expect(link).toHaveAttribute('target', '_blank');
        expect(link).toHaveAttribute('rel', expect.stringContaining('noreferrer'));
    });

    it('has no buttons or form controls and makes no network request', () => {
        const fetchSpy = vi.spyOn(globalThis, 'fetch');
        render(<Page />);
        expect(screen.queryByRole('button')).not.toBeInTheDocument();
        expect(screen.queryByRole('textbox')).not.toBeInTheDocument();
        expect(fetchSpy).not.toHaveBeenCalled();
        fetchSpy.mockRestore();
    });
});
