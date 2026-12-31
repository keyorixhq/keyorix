import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { render } from '../../../test/test-utils';
import { SdksPage } from '../SdksPage';

// SDKS-PAGE-1 guard: developers copy the nearest command from the SDKs & CLI page, so what it
// shows must agree with docs/sdks.md and must not teach an unsafe habit. Every check reads the
// RENDERED page (all text and every code block a visitor can copy) and derives the expected
// names from docs/sdks.md, so a page that drifts from the guide fails here, whichever source
// file the drift lives in.
//
// What it checks:
//   - the Go module on the page is the one docs/sdks.md installs, and the archived
//     keyorix-go module is not named;
//   - REGISTRY below says which packages are on a public registry. A published one installs
//     from it, on the page and in docs/sdks.md. An unpublished one installs from the keyorix-sdks
//     source and never by its registry name (a name nobody owns can be published by anyone, who
//     then receives our users' tokens); the page's and the guide's "not published yet" sentence
//     names its registry and no published one;
//   - every install line on the page (go get, pip install, npm, git clone, mvn) is a line of a
//     fenced code block in docs/sdks.md, so the guide is where install commands are verified;
//   - no code block carries a password: no SDK login call, no "password" string literal, no
//     --password or --value flag; SDK snippets take the token from KEYORIX_TOKEN;
//   - no http:// URL to a host (plain http is for a local test only);
//   - a snippet exists for each of Go, Python, Node.js and Java, and the Go one discards no
//     error with `_`.
// What it does not check: that the CLI flags exist (cli/cmd/sdks_page_commands_test.go does),
// that the snippets build and run (internal/docsdrift/sdks_page_snippets_test.go parses the
// Go one; the PR that added this guard ran all four against a real server).

const repoRoot = join(__dirname, '..', '..', '..', '..', '..');
const sdksDoc = readFileSync(join(repoRoot, 'docs', 'sdks.md'), 'utf8');

function docFencedLines(md: string): Set<string> {
    const lines = new Set<string>();
    let inFence = false;
    for (const raw of md.split('\n')) {
        const line = raw.trim();
        if (line.startsWith('```')) {
            inFence = !inFence;
            continue;
        }
        if (inFence && line) lines.add(line);
    }
    return lines;
}

function renderedPage() {
    const { container } = render(<SdksPage />);
    const blocks = Array.from(container.querySelectorAll('pre')).map((p) => p.textContent ?? '');
    return { text: container.textContent ?? '', blocks };
}

// What is on a public registry today. When a package is published, flip its `published`; this
// guard then names every place on the page and in docs/sdks.md that still has to change.
interface RegistryPackage {
    language: string;
    registry: string;
    published: boolean;
    // Installing it by its registry name: required when published, refused when not.
    registryInstall: RegExp;
    // Installing it from the keyorix-sdks source: required while unpublished.
    sourceInstall: RegExp;
    // Maven only: the same pom dependency is shown either way; while unpublished it resolves from
    // the local repository the source install filled, so it is not refused.
    registryInstallAlsoAfterSource?: boolean;
}

const REGISTRY: RegistryPackage[] = [
    {
        language: 'Go',
        registry: 'Go module proxy',
        published: true,
        registryInstall: /^go get github\.com\/keyorixhq\/keyorix-sdks\/go$/m,
        sourceInstall: /^go get github\.com\/keyorixhq\/keyorix-sdks\/go$/m,
    },
    {
        language: 'Python',
        registry: 'PyPI',
        published: true,
        registryInstall: /^pip3? install\s+["']?keyorix\b(?![-\w])/m,
        sourceInstall: /^pip3? install\s+["']?git\+https:\/\/github\.com\/keyorixhq\/keyorix-sdks/m,
    },
    {
        language: 'Node.js',
        registry: 'npm',
        published: false,
        registryInstall: /^(npm (install|i)|yarn add|pnpm add)\s+["']?(@keyorixhq\/sdk|keyorix)\b/m,
        sourceInstall: /^npm pack \.\/keyorix-sdks\/node$/m,
    },
    {
        language: 'Java',
        registry: 'Maven Central',
        published: false,
        registryInstall: /<artifactId>keyorix-sdk<\/artifactId>/,
        sourceInstall: /^mvn [^\n]*keyorix-sdks\/java[^\n]* install/m,
        registryInstallAlsoAfterSource: true,
    },
];

function notPublishedSentence(text: string): string {
    return text.split(/(?<=\.)\s+/).find((sentence) => /not published yet/i.test(sentence)) ?? '';
}

function docCodeBlocks(md: string): string {
    return Array.from(md.matchAll(/^```[^\n]*\n([\s\S]*?)^```/gm), (m) => m[1]).join('\n');
}

const INSTALL_LINE = /^(go get|pip install|npm (install|pack|i)\b|git clone|mvn\b|yarn add|pnpm add)/;

describe('SDKs & CLI page agrees with docs/sdks.md and teaches no unsafe habit', () => {
    const goModule = /^go get (\S+)$/m.exec(sdksDoc)?.[1];

    it('reads the facts it checks from docs/sdks.md', () => {
        expect(goModule).toBe('github.com/keyorixhq/keyorix-sdks/go');
        expect(sdksDoc).toContain('@keyorixhq/sdk');
        expect(sdksDoc).toContain('com.keyorix:keyorix-sdk');
    });

    it('installs the Go module docs/sdks.md installs, not the archived one', () => {
        const { blocks, text } = renderedPage();
        expect(blocks).toContain(`go get ${goModule}`);
        expect(text).not.toMatch(/keyorixhq\/keyorix-go\b/);
    });

    it.each(REGISTRY)('installs $language the way REGISTRY says ($registry)', (pkg) => {
        const { blocks, text } = renderedPage();
        const places = [
            { where: 'page', code: blocks.join('\n'), sentence: notPublishedSentence(text) },
            { where: 'docs/sdks.md', code: docCodeBlocks(sdksDoc), sentence: notPublishedSentence(sdksDoc) },
        ];
        for (const { where, code, sentence } of places) {
            if (pkg.published) {
                expect(code, `${where}: install ${pkg.language} from ${pkg.registry}`).toMatch(pkg.registryInstall);
                expect(sentence, `${where}: ${pkg.registry} is published`).not.toContain(pkg.registry);
                continue;
            }
            expect(code, `${where}: install ${pkg.language} from keyorix-sdks`).toMatch(pkg.sourceInstall);
            if (!pkg.registryInstallAlsoAfterSource) {
                expect(code, `${where}: unpublished ${pkg.language} installed by name`).not.toMatch(
                    pkg.registryInstall
                );
            }
            expect(sentence, `${where}: say ${pkg.registry} is not published yet`).toContain(pkg.registry);
        }
    });

    it('says "not published yet" only while REGISTRY has an unpublished package', () => {
        const { text } = renderedPage();
        const anyUnpublished = REGISTRY.some((pkg) => !pkg.published);
        expect(/not published yet/i.test(text)).toBe(anyUnpublished);
        expect(/not published yet/i.test(sdksDoc)).toBe(anyUnpublished);
    });

    it('shows only install lines that docs/sdks.md also shows in a code block', () => {
        const { blocks } = renderedPage();
        const docLines = docFencedLines(sdksDoc);
        const installLines = blocks
            .flatMap((b) => b.split('\n').map((l) => l.trim()))
            .filter((l) => INSTALL_LINE.test(l));
        for (const line of installLines) {
            expect(docLines, `page install line not in a docs/sdks.md code block: ${line}`).toContain(line);
        }
        // One install per language at least, so a page that loses them all does not pass vacuously.
        expect(installLines.length).toBeGreaterThanOrEqual(4);
    });

    it('puts no password in any code block', () => {
        const { blocks } = renderedPage();
        for (const b of blocks) {
            expect(b).not.toMatch(/\blogin\s*\(/i);
            expect(b).not.toMatch(/["']password["']/i);
            expect(b).not.toMatch(/--password\b/);
            expect(b).not.toMatch(/--value\b/);
        }
    });

    it('uses no plain-http URL to a host', () => {
        const { text } = renderedPage();
        expect(text).not.toMatch(/http:\/\/[\w[]/);
    });

    it('has a snippet per SDK language, each reading the token from KEYORIX_TOKEN', () => {
        const { blocks } = renderedPage();
        const snippets = {
            go: blocks.find((b) => b.includes('package main')),
            python: blocks.find((b) => /^import keyorix$/m.test(b)),
            node: blocks.find((b) => b.includes("require('@keyorixhq/sdk')")),
            java: blocks.find((b) => b.includes('import com.keyorix.')),
        };
        for (const [lang, snippet] of Object.entries(snippets)) {
            expect(snippet, `${lang} snippet`).toBeDefined();
            expect(snippet, `${lang} snippet reads KEYORIX_TOKEN`).toContain('KEYORIX_TOKEN');
        }
        expect(snippets.go).not.toMatch(/(,\s*_\s*:?=|\b_\s*,[^\n]*:?=)/);
    });
});
