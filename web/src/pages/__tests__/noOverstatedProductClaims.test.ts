import { describe, it, expect } from 'vitest';

// UI-CLAIMS-FIX-1 class guard: product pages must not state compliance or audit coverage
// the product cannot back (a certification, an assessment of the customer, or that every
// access is recorded). The per-page claims tests pin the current wording; this one fails
// when an overstatement of the same kind comes back on any page.
//
// What it does not check: wording outside web/src/pages, text built at runtime, or a
// rephrased overstatement that matches none of the patterns below.
const pageSources = import.meta.glob<string>(['../**/*.tsx', '!../**/__tests__/**', '!../**/*.test.tsx'], {
    query: '?raw',
    import: 'default',
    eager: true,
});

const OVERSTATEMENTS: RegExp[] = [
    /compliance score/i,
    /SOC 2 Type II/i,
    /every secret access/i,
    /full audit trails?/i,
    /satisfying ENS/i,
    /complete record of all/i,
    /complete activity record/i,
];

describe('product pages: no overstated compliance or audit claims', () => {
    it('scans a non-empty set of pages', () => {
        expect(Object.keys(pageSources).length).toBeGreaterThan(10);
        expect(Object.keys(pageSources)).toContain('../compliance/CompliancePage.tsx');
    });

    it.each(OVERSTATEMENTS.map((re) => [re.source, re] as const))('no page contains "%s"', (_name, re) => {
        const hits = Object.entries(pageSources)
            .filter(([, src]) => re.test(src))
            .map(([path]) => path);
        expect(hits).toEqual([]);
    });
});
