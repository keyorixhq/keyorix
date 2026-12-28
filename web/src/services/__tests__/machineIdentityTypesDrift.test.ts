// The create form offers MACHINE_IDENTITY_TYPES; the server accepts pkg/machinetypes.All (#5822).
// The web has no endpoint that returns the server's list, so this test reads the Go source and
// fails when the two sets differ in either direction (a type the server accepts that the form
// cannot offer, or one the form offers that the server would refuse).
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { MACHINE_IDENTITY_TYPES } from '../machineIdentities';

const goFile = resolve(import.meta.dirname, '../../../../pkg/machinetypes/machinetypes.go');

function serverTypes(): string[] {
    const m = /var All = \[\]string\{([^}]*)\}/.exec(readFileSync(goFile, 'utf8'));
    if (!m) throw new Error('pkg/machinetypes: `var All = []string{...}` not found; update this test with the Go file');
    return [...m[1]!.matchAll(/"([^"]+)"/g)].map((x) => x[1]!);
}

describe('machine identity types match the server list', () => {
    it('reads a non-empty list from pkg/machinetypes', () => {
        expect(serverTypes().length).toBeGreaterThan(0);
    });

    it('the web list and pkg/machinetypes.All are the same set', () => {
        expect([...MACHINE_IDENTITY_TYPES].sort()).toEqual([...serverTypes()].sort());
    });
});
