// A duplicate key in the EVENT_LABELS literal is silently last-wins at run time
// (CodeQL js/duplicate-property, js/overwritten-property) and a TS1117 error under
// tsc. It hid a label that disagreed with its twin: the earlier value was dead code.
// This reads the table as text, so it sees the duplicates the evaluated object has
// already collapsed.
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { EVENT_LABELS } from '../eventLabels';

// vitest runs from web/ (jsdom, so import.meta.url is not a file URL).
const source = readFileSync(resolve(process.cwd(), 'src/utils/eventLabels.ts'), 'utf8');

function eventLabelsLiteral(): string {
    const start = source.indexOf('export const EVENT_LABELS');
    const end = source.indexOf('\n};', start);
    expect(start, 'EVENT_LABELS declaration not found').toBeGreaterThanOrEqual(0);
    expect(end, 'end of EVENT_LABELS literal not found').toBeGreaterThan(start);
    return source.slice(start, end);
}

describe('EVENT_LABELS literal', () => {
    it('has no duplicate keys', () => {
        const keys = [...eventLabelsLiteral().matchAll(/^\s+'([^']+)':/gm)].map((m) => m[1]);
        expect(keys.length, 'the key scan is not vacuous').toBeGreaterThan(200);
        const seen = new Set<string>();
        const dupes = new Set<string>();
        for (const k of keys) {
            if (seen.has(k)) dupes.add(k);
            seen.add(k);
        }
        expect([...dupes]).toEqual([]);
    });

    it('keeps the label the audit page showed before the duplicates were removed', () => {
        expect(EVENT_LABELS['environment.secrets_copy_started']).toBe('Environment secrets copy started');
        expect(EVENT_LABELS['environment.clone_started']).toBe('Environment clone started');
        expect(EVENT_LABELS['compliance.evidence_delivery_failed']).toBe('Evidence delivery failed');
        expect(EVENT_LABELS['audit.exported']).toBe('Audit log exported');
        expect(EVENT_LABELS['secret.access_log_exported']).toBe('Secret access log exported');
    });
});
