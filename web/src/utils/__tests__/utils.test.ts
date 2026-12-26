import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import {
    cn,
    maskSensitiveData,
    sanitizeInput,
    isValidEmail,
    formatRelativeTime,
    parseServerDate,
    formatDateShort,
    generateId,
    generateSecret,
    triggerBlobDownload,
    copyToClipboard,
    CLIPBOARD_NOT_CLEARED_NOTICE,
    debounce,
    throttle,
    storage,
    url,
} from '../index';

describe('cn', () => {
    it('joins truthy class names and drops falsy ones', () => {
        expect(cn('a', 'b')).toBe('a b');
        expect(cn('a', false, null, undefined, 'b')).toBe('a b');
        expect(cn(false, null, undefined)).toBe('');
    });
});

describe('maskSensitiveData', () => {
    it('keeps the first N chars and masks the rest', () => {
        expect(maskSensitiveData('secretvalue')).toBe('secr' + '*'.repeat('secretvalue'.length - 4));
        expect(maskSensitiveData('abcdefgh', 2)).toBe('ab******');
    });

    it('fully masks values no longer than the visible window', () => {
        expect(maskSensitiveData('abc')).toBe('***');
        expect(maskSensitiveData('abcd')).toBe('****');
    });
});

describe('sanitizeInput', () => {
    it('escapes HTML to prevent injection', () => {
        expect(sanitizeInput('<b>x</b>')).toBe('&lt;b&gt;x&lt;/b&gt;');
        expect(sanitizeInput('<script>alert(1)</script>')).toBe('&lt;script&gt;alert(1)&lt;/script&gt;');
    });

    it('leaves plain text untouched', () => {
        expect(sanitizeInput('hello world')).toBe('hello world');
    });
});

describe('isValidEmail', () => {
    it('accepts well-formed addresses', () => {
        expect(isValidEmail('user@example.com')).toBe(true);
        expect(isValidEmail('a.b+c@sub.domain.io')).toBe(true);
    });

    it('rejects malformed addresses', () => {
        expect(isValidEmail('nope')).toBe(false);
        expect(isValidEmail('user@host')).toBe(false); // no TLD dot
        expect(isValidEmail('user @example.com')).toBe(false); // space
        expect(isValidEmail('')).toBe(false);
    });
});

describe('formatRelativeTime', () => {
    it('buckets by elapsed time', () => {
        const ago = (ms: number) => new Date(Date.now() - ms).toISOString();
        expect(formatRelativeTime(ago(5_000))).toBe('just now');
        expect(formatRelativeTime(ago(2 * 60_000))).toBe('2 minutes ago');
        expect(formatRelativeTime(ago(3 * 3_600_000))).toBe('3 hours ago');
        expect(formatRelativeTime(ago(2 * 86_400_000))).toBe('2 days ago');
    });

    it('uses the singular for exactly one unit', () => {
        const ago = (ms: number) => new Date(Date.now() - ms).toISOString();
        expect(formatRelativeTime(ago(60_000 + 5_000))).toBe('1 minute ago');
        expect(formatRelativeTime(ago(3_600_000 + 5_000))).toBe('1 hour ago');
        expect(formatRelativeTime(ago(86_400_000 + 5_000))).toBe('1 day ago');
    });
});

describe('generateId', () => {
    it('uses crypto.randomUUID when available (secure context)', () => {
        const id = generateId();
        expect(typeof id).toBe('string');
        expect(id.length).toBeGreaterThan(0);
        expect(crypto.randomUUID).toHaveBeenCalled();
    });

    it('falls back to a getRandomValues UUIDv4 when randomUUID is undefined (insecure HTTP context)', () => {
        const original = crypto.randomUUID;
        try {
            // Simulate plain-HTTP-on-a-LAN-IP: crypto.randomUUID is undefined there.
            (crypto as unknown as { randomUUID?: unknown }).randomUUID = undefined;
            const id = generateId();
            // RFC4122 v4 shape (8-4-4-4-12, version nibble 4, variant 8/9/a/b).
            expect(id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
        } finally {
            (crypto as unknown as { randomUUID?: unknown }).randomUUID = original;
        }
    });
});

describe('debounce / throttle', () => {
    beforeEach(() => vi.useFakeTimers());
    afterEach(() => vi.useRealTimers());

    it('debounce collapses rapid calls into a single trailing call', () => {
        const fn = vi.fn();
        const debounced = debounce(fn, 100);
        debounced();
        debounced();
        debounced();
        expect(fn).not.toHaveBeenCalled();
        vi.advanceTimersByTime(100);
        expect(fn).toHaveBeenCalledTimes(1);
    });

    it('throttle fires immediately then suppresses until the window passes', () => {
        const fn = vi.fn();
        const throttled = throttle(fn, 100);
        throttled();
        throttled();
        throttled();
        expect(fn).toHaveBeenCalledTimes(1);
        vi.advanceTimersByTime(100);
        throttled();
        expect(fn).toHaveBeenCalledTimes(2);
    });
});

describe('formatDateShort', () => {
    it('returns a dash for null/undefined/empty values', () => {
        expect(formatDateShort(null)).toBe('—');
        expect(formatDateShort(undefined)).toBe('—');
        expect(formatDateShort('')).toBe('—');
    });

    it('formats a valid ISO string as a short date', () => {
        expect(formatDateShort('2026-03-15T00:00:00Z')).toMatch(/2026/);
    });

    it('falls back to the raw input when formatting throws', () => {
        const spy = vi.spyOn(Date.prototype, 'toLocaleDateString').mockImplementation(() => {
            throw new Error('formatting blew up');
        });
        try {
            expect(formatDateShort('2026-03-15T00:00:00Z')).toBe('2026-03-15T00:00:00Z');
        } finally {
            spy.mockRestore();
        }
    });
});

describe('generateSecret', () => {
    it('delegates to crypto.getRandomValues and returns a 32-character URL-safe string', () => {
        const secret = generateSecret();
        expect(secret).toHaveLength(32);
        expect(secret).toMatch(/^[A-Za-z0-9_-]{32}$/);
        expect(crypto.getRandomValues).toHaveBeenCalled();
    });
});

describe('triggerBlobDownload', () => {
    it('creates an object URL, clicks a synthetic anchor, then revokes the URL', () => {
        const createObjectURLSpy = vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:mock-url');
        const revokeObjectURLSpy = vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => {});
        const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

        const blob = new Blob(['csv,data'], { type: 'text/csv' });
        triggerBlobDownload(blob, 'export.csv');

        expect(createObjectURLSpy).toHaveBeenCalledWith(blob);
        expect(clickSpy).toHaveBeenCalledTimes(1);
        expect(revokeObjectURLSpy).toHaveBeenCalledWith('blob:mock-url');

        createObjectURLSpy.mockRestore();
        revokeObjectURLSpy.mockRestore();
        clickSpy.mockRestore();
    });
});

describe('copyToClipboard', () => {
    beforeEach(() => {
        vi.useFakeTimers();
        // mockReset, not mockClear: an unconsumed mock*Once must not leak into the next test.
        vi.mocked(navigator.clipboard.writeText).mockReset();
        vi.mocked(navigator.clipboard.readText).mockReset();
        document.querySelectorAll('[data-testid="clipboard-notice"]').forEach((el) => el.remove());
    });
    afterEach(() => {
        vi.useRealTimers();
        vi.restoreAllMocks();
    });

    it('copies the text, then clears the clipboard after the timeout', async () => {
        const writeTextSpy = vi
            .spyOn(navigator.clipboard, 'writeText')
            .mockResolvedValueOnce(undefined) // initial copy
            .mockResolvedValueOnce(undefined); // scheduled clear
        vi.spyOn(navigator.clipboard, 'readText').mockResolvedValue('super-secret');

        await copyToClipboard('super-secret', 1000);
        expect(writeTextSpy).toHaveBeenNthCalledWith(1, 'super-secret');

        await vi.advanceTimersByTimeAsync(1000);
        expect(writeTextSpy).toHaveBeenNthCalledWith(2, '');
    });

    it('logs a warning (without throwing) when clearing the clipboard after the timeout fails', async () => {
        const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
        vi.spyOn(navigator.clipboard, 'writeText')
            .mockResolvedValueOnce(undefined) // initial copy succeeds
            .mockRejectedValueOnce(new Error('clear failed')); // scheduled clear fails
        vi.spyOn(navigator.clipboard, 'readText').mockResolvedValue('super-secret');

        await copyToClipboard('super-secret', 1000);
        await vi.advanceTimersByTimeAsync(1000);

        expect(warnSpy).toHaveBeenCalledWith('Failed to clear clipboard:', expect.any(Error));
    });

    it('does not clear the clipboard when it no longer holds the copied value (F7)', async () => {
        const writeTextSpy = vi.spyOn(navigator.clipboard, 'writeText').mockResolvedValue(undefined);
        vi.spyOn(navigator.clipboard, 'readText').mockResolvedValue('something the user copied later');

        await copyToClipboard('super-secret', 1000);
        await vi.advanceTimersByTimeAsync(1000);

        expect(writeTextSpy).toHaveBeenCalledTimes(1); // only the initial copy, no clear
        expect(document.querySelector('[data-testid="clipboard-notice"]')).toBeNull();
    });

    it('still clears when the clipboard cannot be read (permission denied) (F7)', async () => {
        const writeTextSpy = vi.spyOn(navigator.clipboard, 'writeText').mockResolvedValue(undefined);
        vi.spyOn(navigator.clipboard, 'readText').mockRejectedValue(new DOMException('denied', 'NotAllowedError'));

        await copyToClipboard('super-secret', 1000);
        await vi.advanceTimersByTimeAsync(1000);

        expect(writeTextSpy).toHaveBeenNthCalledWith(2, '');
        expect(document.querySelector('[data-testid="clipboard-notice"]')).toBeNull();
    });

    it('shows a visible notice when the clear itself is refused (F7)', async () => {
        vi.spyOn(console, 'warn').mockImplementation(() => {});
        vi.spyOn(navigator.clipboard, 'writeText')
            .mockResolvedValueOnce(undefined) // initial copy succeeds
            .mockRejectedValueOnce(new DOMException('Document is not focused', 'NotAllowedError')); // clear refused
        vi.spyOn(navigator.clipboard, 'readText').mockRejectedValue(new DOMException('Document is not focused'));

        await copyToClipboard('super-secret', 1000);
        await vi.advanceTimersByTimeAsync(1000);

        const notice = document.querySelector('[data-testid="clipboard-notice"]');
        expect(notice?.getAttribute('role')).toBe('alert');
        expect(notice?.textContent).toBe(CLIPBOARD_NOT_CLEARED_NOTICE);

        await vi.advanceTimersByTimeAsync(15000);
        expect(document.querySelector('[data-testid="clipboard-notice"]')).toBeNull();
    });

    it('throws (wrapping the cause) when the initial copy itself fails', async () => {
        const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
        const cause = new Error('permission denied');
        vi.spyOn(navigator.clipboard, 'writeText').mockRejectedValueOnce(cause);

        await expect(copyToClipboard('super-secret', 1000)).rejects.toThrow('Failed to copy to clipboard');
        expect(errorSpy).toHaveBeenCalledWith('Failed to copy to clipboard:', cause);
    });
});

describe('storage', () => {
    afterEach(() => vi.restoreAllMocks());

    it('get parses and returns a stored JSON value', () => {
        vi.spyOn(localStorage, 'getItem').mockReturnValueOnce(JSON.stringify({ a: 1 }));
        expect(storage.get('key')).toEqual({ a: 1 });
    });

    it('get falls back to the default (or null) when nothing is stored', () => {
        vi.spyOn(localStorage, 'getItem').mockReturnValueOnce(null);
        expect(storage.get('missing')).toBeNull();
        vi.spyOn(localStorage, 'getItem').mockReturnValueOnce(null);
        expect(storage.get('missing', 'fallback')).toBe('fallback');
    });

    it('get returns the default (or null) and logs when reading/parsing throws', () => {
        const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
        vi.spyOn(localStorage, 'getItem').mockReturnValueOnce('{not valid json');
        expect(storage.get('bad')).toBeNull();
        expect(errorSpy).toHaveBeenCalledWith(
            expect.stringContaining('Error reading from localStorage key "bad"'),
            expect.any(Error)
        );

        vi.spyOn(localStorage, 'getItem').mockReturnValueOnce('{not valid json');
        expect(storage.get('bad', 'fallback')).toBe('fallback');
    });

    it('set writes the JSON-encoded value', () => {
        const setItemSpy = vi.spyOn(localStorage, 'setItem').mockImplementation(() => {});
        storage.set('key', { a: 1 });
        expect(setItemSpy).toHaveBeenCalledWith('key', JSON.stringify({ a: 1 }));
    });

    it('set logs (without throwing) when writing fails', () => {
        const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
        vi.spyOn(localStorage, 'setItem').mockImplementationOnce(() => {
            throw new Error('quota exceeded');
        });
        expect(() => storage.set('key', 'value')).not.toThrow();
        expect(errorSpy).toHaveBeenCalledWith(
            expect.stringContaining('Error writing to localStorage key "key"'),
            expect.any(Error)
        );
    });

    it('remove deletes the key', () => {
        const removeItemSpy = vi.spyOn(localStorage, 'removeItem').mockImplementation(() => {});
        storage.remove('key');
        expect(removeItemSpy).toHaveBeenCalledWith('key');
    });

    it('remove logs (without throwing) when removal fails', () => {
        const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
        vi.spyOn(localStorage, 'removeItem').mockImplementationOnce(() => {
            throw new Error('boom');
        });
        expect(() => storage.remove('key')).not.toThrow();
        expect(errorSpy).toHaveBeenCalledWith(
            expect.stringContaining('Error removing localStorage key "key"'),
            expect.any(Error)
        );
    });

    it('clear wipes all storage', () => {
        const clearSpy = vi.spyOn(localStorage, 'clear').mockImplementation(() => {});
        storage.clear();
        expect(clearSpy).toHaveBeenCalledOnce();
    });

    it('clear logs (without throwing) when clearing fails', () => {
        const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
        vi.spyOn(localStorage, 'clear').mockImplementationOnce(() => {
            throw new Error('boom');
        });
        expect(() => storage.clear()).not.toThrow();
        expect(errorSpy).toHaveBeenCalledWith('Error clearing localStorage:', expect.any(Error));
    });
});

describe('url', () => {
    describe('buildUrl', () => {
        it('sets query params for defined values and skips undefined/null ones', () => {
            const built = url.buildUrl('https://example.com/path', {
                keep: 'yes',
                zero: 0,
                flag: true,
                dropped: undefined as unknown as string,
                alsoDropped: null as unknown as string,
            });

            const parsed = new URL(built);
            expect(parsed.searchParams.get('keep')).toBe('yes');
            expect(parsed.searchParams.get('zero')).toBe('0');
            expect(parsed.searchParams.get('flag')).toBe('true');
            expect(parsed.searchParams.has('dropped')).toBe(false);
            expect(parsed.searchParams.has('alsoDropped')).toBe(false);
        });
    });

    describe('getQueryParams', () => {
        it('parses the current window location search string into a Map', () => {
            window.history.pushState({}, '', '/somewhere?foo=bar&baz=qux');
            const params = url.getQueryParams();
            expect(params).toBeInstanceOf(Map);
            expect(params.get('foo')).toBe('bar');
            expect(params.get('baz')).toBe('qux');
        });

        it('returns an empty Map when there is no query string', () => {
            window.history.pushState({}, '', '/somewhere');
            expect(url.getQueryParams().size).toBe(0);
        });
    });
});

// #2553: server timestamps without a zone designator were parsed as LOCAL time,
// skewing relative times by the viewer's UTC offset. TZ is pinned to a non-UTC
// zone (set before any Date is built) so the bug is observable; the guard below
// fails loudly if the runtime ignored it, rather than passing vacuously in UTC.
describe('parseServerDate / formatRelativeTime across timezones (#2553)', () => {
    const NOW = new Date('2026-10-03T10:15:00Z');
    let prevTZ: string | undefined;

    beforeEach(() => {
        prevTZ = process.env.TZ;
        process.env.TZ = 'Europe/Madrid';
        // Madrid is UTC+2 in October (CEST): getTimezoneOffset() === -120.
        expect(new Date('2026-10-03T10:00:00Z').getTimezoneOffset()).toBe(-120);
        vi.useFakeTimers();
        vi.setSystemTime(NOW);
    });

    afterEach(() => {
        vi.useRealTimers();
        if (prevTZ === undefined) delete process.env.TZ;
        else process.env.TZ = prevTZ;
    });

    it.each([
        ['zone-less space form', '2026-10-03 10:00:00'],
        ['zone-less ISO form', '2026-10-03T10:00:00'],
        ['zone-less with nanoseconds', '2026-10-03 10:00:00.000000000'],
        ['short +00 offset (pg text form)', '2026-10-03 10:00:00.000000+00'],
        ['explicit Z', '2026-10-03T10:00:00Z'],
        ['explicit +00:00', '2026-10-03T10:00:00+00:00'],
        ['non-UTC offset', '2026-10-03T12:00:00+02:00'],
    ])('%s is read as 10:00 UTC, i.e. "15 minutes ago"', (_n, ts) => {
        expect(parseServerDate(ts).toISOString().slice(0, 19)).toBe('2026-10-03T10:00:00');
        expect(formatRelativeTime(ts)).toBe('15 minutes ago');
    });
});
