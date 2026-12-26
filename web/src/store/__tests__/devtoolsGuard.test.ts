import { describe, expect, it } from 'vitest';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';

// zustand's devtools middleware publishes every state change to any installed
// browser extension. A store may use it only in dev builds:
//   devtools(creator, { name: '...', enabled: import.meta.env.DEV })
// This guard fails on any `devtools(` call in non-test source that does not carry
// `enabled: import.meta.env.DEV` in its options, so a new store cannot ship it in
// production. Importing devtools under another name (`devtools as dt`) is refused
// too, because the call scan only knows the name `devtools`. GUARD_ROOT lets the red proof point the scan at a copy of the base tree.

const ENABLED_DEV = /enabled:\s*import\.meta\.env\.DEV\b/;

/** Returns the 1-based line of every `devtools(` call whose options lack the DEV gate. */
export function findUngatedDevtools(source: string): number[] {
    const bad: number[] = [];
    const call = /\bdevtools\(/g;
    for (let m = call.exec(source); m; m = call.exec(source)) {
        // Walk to the matching close paren; the options object is inside the call.
        let depth = 1;
        let i = m.index + m[0].length;
        while (i < source.length && depth > 0) {
            if (source[i] === '(') depth++;
            else if (source[i] === ')') depth--;
            i++;
        }
        if (!ENABLED_DEV.test(source.slice(m.index, i))) {
            bad.push(source.slice(0, m.index).split('\n').length);
        }
    }
    return bad;
}

/** Returns the 1-based line of every import that renames zustand's devtools (the call scan would miss it). */
export function findAliasedDevtools(source: string): number[] {
    const bad: number[] = [];
    const imp = /import\s*(?:type\s*)?\{([^}]*)\}\s*from\s*['"]zustand\/middleware['"]/g;
    for (let m = imp.exec(source); m; m = imp.exec(source)) {
        if (/\bdevtools\s+as\b/.test(m[1])) bad.push(source.slice(0, m.index).split('\n').length);
    }
    return bad;
}

const sourceFiles = (dir: string): string[] =>
    readdirSync(dir).flatMap((name) => {
        const p = join(dir, name);
        if (statSync(p).isDirectory()) return name === '__tests__' || name === 'test' ? [] : sourceFiles(p);
        return /\.(ts|tsx)$/.test(name) && !/\.test\.(ts|tsx)$/.test(name) ? [p] : [];
    });

describe('zustand devtools is dev-only (F11)', () => {
    it('the detector flags a store that enables devtools unconditionally', () => {
        const bad = `export const useX = create()(\n    devtools(\n        persist(init, { name: 'x' }),\n        { name: 'x-store' }\n    )\n);`;
        expect(findUngatedDevtools(bad)).toEqual([2]);
    });

    it('the detector accepts a store gated on import.meta.env.DEV', () => {
        const ok = `create()(devtools(persist(init, { name: 'x' }), { name: 'x', enabled: import.meta.env.DEV }))`;
        expect(findUngatedDevtools(ok)).toEqual([]);
    });

    it('the detector rejects a gate on anything but DEV', () => {
        expect(findUngatedDevtools(`devtools(init, { name: 'x', enabled: true })`)).toEqual([1]);
        expect(findUngatedDevtools(`devtools(init, { name: 'x', enabled: !import.meta.env.PROD })`)).toEqual([1]);
    });

    it('the detector flags devtools imported under another name', () => {
        expect(findAliasedDevtools(`import { devtools as dt, persist } from 'zustand/middleware';`)).toEqual([1]);
        expect(findAliasedDevtools(`import {\n    persist,\n    devtools as d,\n} from "zustand/middleware";`)).toEqual(
            [1]
        );
        expect(findAliasedDevtools(`import { devtools, persist } from 'zustand/middleware';`)).toEqual([]);
    });

    it('no source file under src/ enables devtools in production', () => {
        const root = process.env.GUARD_ROOT ?? join(__dirname, '..', '..');
        const files = sourceFiles(root);
        expect(files.length).toBeGreaterThan(50); // the walk found the tree, not an empty dir
        const offenders = files.flatMap((f) => {
            const src = readFileSync(f, 'utf8');
            return [...findUngatedDevtools(src), ...findAliasedDevtools(src)].map((line) => `${f}:${line}`);
        });
        expect(offenders).toEqual([]);
    });
});
