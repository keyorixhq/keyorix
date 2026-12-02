// Drift guard for src/types/api-generated.ts, run under `pnpm test`.
// check-api-types-fresh.mjs does the same comparison as a CI step; this test
// makes `pnpm test` catch a stale generated file too, so the drift shows up
// locally before a PR's web gate does. It regenerates into a temp file and
// compares byte for byte against the committed file.
import { describe, it, expect } from 'vitest';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const WEB_DIR = resolve(import.meta.dirname, '..');
const COMMITTED_PATH = join(WEB_DIR, 'src/types/api-generated.ts');
const SPEC_PATH = join(WEB_DIR, '../server/http/handlers/openapi.yaml');
const GENERATOR = join(WEB_DIR, 'node_modules/.bin/openapi-typescript');

function regenerate() {
    const dir = mkdtempSync(join(tmpdir(), 'api-types-test-'));
    try {
        const out = join(dir, 'api-generated.ts');
        execFileSync(GENERATOR, [SPEC_PATH, '-o', out], { stdio: ['ignore', 'ignore', 'pipe'] });
        return readFileSync(out, 'utf8');
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
}

// Returns the 1-based number of the first line where the two texts differ, or
// 0 when they are identical.
function firstDifferingLine(committed, fresh) {
    if (committed === fresh) return 0;
    const a = committed.split('\n');
    const b = fresh.split('\n');
    const n = Math.max(a.length, b.length);
    for (let i = 0; i < n; i++) {
        if (a[i] !== b[i]) return i + 1;
    }
    return 0;
}

describe('api-generated.ts freshness', () => {
    const fresh = regenerate();
    const committed = readFileSync(COMMITTED_PATH, 'utf8');

    it('committed file matches a fresh regeneration from openapi.yaml', () => {
        const line = firstDifferingLine(committed, fresh);
        expect(
            line,
            `src/types/api-generated.ts is stale (first difference at line ${line}); run \`pnpm generate:api-types\` in web/ and commit the result`
        ).toBe(0);
    });

    it('RED: an edited copy of the committed file is reported as drift', () => {
        const tampered = committed.replace(
            'export interface paths {',
            'export interface paths {\n    "/api/v1/drift": never;'
        );
        expect(tampered).not.toBe(committed);
        expect(firstDifferingLine(tampered, fresh)).toBeGreaterThan(0);
    });

    it('RED: a dropped operation in a copy is reported as drift', () => {
        const truncated = committed.slice(0, committed.length - 200);
        expect(firstDifferingLine(truncated, fresh)).toBeGreaterThan(0);
    });
});
