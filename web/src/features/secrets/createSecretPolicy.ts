import { SecretPolicy } from '../../types';
import { isPatternSafe, testPatternSafely } from '../../utils/safeRegex';

// secretNameError returns a client-side validation message, or '' when ok.
// The server re-validates regardless — this just gives faster feedback.
export function secretNameError(namePolicy: SecretPolicy['name'] | undefined, name: string): string {
    if (!namePolicy?.enabled) return '';
    if (namePolicy.max_length && name.length > namePolicy.max_length) {
        return `Name exceeds the ${namePolicy.max_length}-character maximum.`;
    }
    if (namePolicy.pattern) {
        // testPatternSafely refuses to run patterns that look like
        // catastrophic-backtracking shapes (or oversized input) -- see
        // src/utils/safeRegex.ts for why a same-thread timeout can't
        // substitute for that check.
        const result = testPatternSafely(namePolicy.pattern, name);
        if (!result.skipped && !result.matches) {
            return `Name must match the pattern ${namePolicy.pattern}.`;
        }
    }
    return '';
}

export function resolveNameHint(policy: SecretPolicy['name'] | undefined): string {
    if (!policy?.enabled) return '';
    return [
        policy.pattern ? `must match ${policy.pattern}` : '',
        policy.max_length ? `max ${policy.max_length} chars` : '',
    ]
        .filter(Boolean)
        .join('; ');
}

// The naming-policy pattern is admin-configured but untrusted from the
// browser's perspective -- a catastrophic-backtracking shape (e.g. `(a+)+$`)
// would hang this tab. When the pattern looks unsafe the live client-side check
// is skipped (the server still enforces it on submit) and the form says so.
export function checkNamePatternUnsafe(policy: SecretPolicy['name'] | undefined): boolean {
    return !!policy?.enabled && !!policy.pattern && !isPatternSafe(policy.pattern);
}
