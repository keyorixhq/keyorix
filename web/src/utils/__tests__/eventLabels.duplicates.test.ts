// A duplicate key in an EVENT_LABELS group literal is silently last-wins at run time
// (CodeQL js/duplicate-property, js/overwritten-property) and a TS1117 error under
// tsc. It hid a label that disagreed with its twin: the earlier value was dead code.
// The table is split into group modules (src/utils/eventLabels/*.ts), so a key can
// also sit in two groups, where the merge silently lets the later group win. This
// reads every group file as text, so it sees the duplicates the evaluated object has
// already collapsed, and checks that every group file is registered in the index
// (an unregistered group would drop its labels without any error).
import { describe, it, expect } from 'vitest';
import { readdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { EVENT_LABELS, EVENT_LABEL_GROUPS } from '../eventLabels';

// vitest runs from web/ (jsdom, so import.meta.url is not a file URL).
const dir = resolve(process.cwd(), 'src/utils/eventLabels');
const groupFiles = readdirSync(dir)
    .filter((f) => f.endsWith('.ts') && f !== 'index.ts')
    .sort();

function keysOf(file: string): string[] {
    const source = readFileSync(resolve(dir, file), 'utf8');
    const start = source.indexOf('export const');
    const end = source.indexOf('\n};', start);
    expect(start, `${file}: label declaration not found`).toBeGreaterThanOrEqual(0);
    expect(end, `${file}: end of label literal not found`).toBeGreaterThan(start);
    return [...source.slice(start, end).matchAll(/^\s+'([^']+)':/gm)].map((m) => m[1] as string);
}

describe('EVENT_LABELS group modules', () => {
    it('finds the group files at all (the scan is not vacuous)', () => {
        expect(groupFiles.length).toBeGreaterThan(10);
        const total = groupFiles.reduce((n, f) => n + keysOf(f).length, 0);
        expect(total).toBeGreaterThan(200);
    });

    it('has no duplicate key inside one group', () => {
        const dupes: string[] = [];
        for (const f of groupFiles) {
            const seen = new Set<string>();
            for (const k of keysOf(f)) {
                if (seen.has(k)) dupes.push(`${f}: ${k}`);
                seen.add(k);
            }
        }
        expect(dupes).toEqual([]);
    });

    it('has no key in two groups', () => {
        const home = new Map<string, string>();
        const dupes: string[] = [];
        for (const f of groupFiles) {
            for (const k of new Set(keysOf(f))) {
                const first = home.get(k);
                if (first) dupes.push(`${k}: ${first} and ${f}`);
                else home.set(k, f);
            }
        }
        expect(dupes).toEqual([]);
    });

    it('registers every group file in the index, and nothing else', () => {
        expect(Object.keys(EVENT_LABEL_GROUPS).sort()).toEqual(groupFiles.map((f) => f.replace(/\.ts$/, '')));
    });

    it('merges every group key into EVENT_LABELS (nothing lost, nothing overwritten)', () => {
        const total = Object.values(EVENT_LABEL_GROUPS).reduce((n, g) => n + Object.keys(g).length, 0);
        expect(Object.keys(EVENT_LABELS).length).toBe(total);
    });

    it('keeps the label the audit page showed before the duplicates were removed', () => {
        expect(EVENT_LABELS['environment.secrets_copy_started']).toBe('Environment secrets copy started');
        expect(EVENT_LABELS['environment.clone_started']).toBe('Environment clone started');
        expect(EVENT_LABELS['compliance.evidence_delivery_failed']).toBe('Evidence delivery failed');
        expect(EVENT_LABELS['audit.exported']).toBe('Audit log exported');
        expect(EVENT_LABELS['secret.access_log_exported']).toBe('Secret access log exported');
    });
});
