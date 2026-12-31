// One place that turns a server audit event type ("mfa.login_verified") or a
// secret-access verb ("versions_list") into customer-facing text. The dashboard
// feed, project Activity tab, Audit page and a secret's "Recent access" panel
// all use it, so a new server event never shows up as a raw identifier on one
// screen and a friendly label on another.
//
// The table is split into group modules next to this file (auth.ts, mfa.ts, ...), so two
// PRs that add events to different groups never edit the same file. Where a new event goes:
//   - into the group file whose existing keys share its prefix (`rg "'secret\." web/src/utils/eventLabels`
//     shows the prefix's home), as one new line `'<event>': '<label>',`;
//   - if no group fits, a new group file `eventLabels/<group>.ts` exporting `<GROUP>_LABELS`, plus its
//     import and one line in EVENT_LABEL_GROUPS below (the only shared edit, needed once per group).
// A key may live in exactly one group; __tests__/eventLabels.duplicates.test.ts fails a key in two
// groups (or twice in one), and a group file missing from EVENT_LABEL_GROUPS (its labels would be
// silently dropped). Do not reword a label here without a product reason: the audit page,
// dashboard and compliance views show these texts.

import { AUTH_LABELS } from './auth';
import { MFA_LABELS } from './mfa';
import { SECRETS_LABELS } from './secrets';
import { MACHINE_IDENTITIES_LABELS } from './machineIdentities';
import { PROJECTS_USERS_LABELS } from './projectsUsers';
import { RBAC_LABELS } from './rbac';
import { BREAK_GLASS_ADMIN_LABELS } from './breakGlassAdmin';
import { ACCOUNTS_LABELS } from './accounts';
import { MFA_RESET_LABELS } from './mfaReset';
import { ANOMALIES_LABELS } from './anomalies';
import { SCIM_LABELS } from './scim';
import { DYNAMIC_SECRETS_LABELS } from './dynamicSecrets';
import { ENCRYPTION_LABELS } from './encryption';
import { AUDIT_INTEGRITY_LABELS } from './auditIntegrity';
import { SECRETS_MORE_LABELS } from './secretsMore';
import { ACCESS_REVIEWS_LABELS } from './accessReviews';
import { COMPLIANCE_LABELS } from './compliance';
import { TLS_LABELS } from './tls';

type Labels = Readonly<Record<string, string>>;

// Group modules in lookup order. The key is the file name under eventLabels/.
export const EVENT_LABEL_GROUPS: Readonly<Record<string, Labels>> = {
    auth: AUTH_LABELS,
    mfa: MFA_LABELS,
    secrets: SECRETS_LABELS,
    machineIdentities: MACHINE_IDENTITIES_LABELS,
    projectsUsers: PROJECTS_USERS_LABELS,
    rbac: RBAC_LABELS,
    breakGlassAdmin: BREAK_GLASS_ADMIN_LABELS,
    accounts: ACCOUNTS_LABELS,
    mfaReset: MFA_RESET_LABELS,
    anomalies: ANOMALIES_LABELS,
    scim: SCIM_LABELS,
    dynamicSecrets: DYNAMIC_SECRETS_LABELS,
    encryption: ENCRYPTION_LABELS,
    auditIntegrity: AUDIT_INTEGRITY_LABELS,
    secretsMore: SECRETS_MORE_LABELS,
    accessReviews: ACCESS_REVIEWS_LABELS,
    compliance: COMPLIANCE_LABELS,
    tls: TLS_LABELS,
};

export const EVENT_LABELS: Labels = Object.assign({}, ...Object.values(EVENT_LABEL_GROUPS));

// Words that must stay upper-case when a fallback label is built from a raw name.
const ACRONYMS = new Set(['mfa', 'sso', 'api', 'pat', 'rbac', 'ip', 'id', 'acl', 'tls', 'oidc', 'saml', 'kek', 'csv']);

/** "mfa.login_verified" -> "MFA login verified". Used only when no curated label exists. */
export function humanizeEventName(raw: string): string {
    const words = raw
        .replace(/[._]+/g, ' ')
        .trim()
        .split(/\s+/)
        .filter(Boolean)
        .map((w) => (ACRONYMS.has(w.toLowerCase()) ? w.toUpperCase() : w.toLowerCase()));
    if (words.length === 0) return raw;
    const first = words[0] as string;
    words[0] = first === first.toUpperCase() ? first : first.charAt(0).toUpperCase() + first.slice(1);
    return words.join(' ');
}

/** Friendly label for a server audit event type. Never returns a dotted/snake_case identifier. */
export function eventLabel(eventType: string | null | undefined, stripPrefix?: string): string {
    if (!eventType) return '—';
    if (EVENT_LABELS[eventType]) return EVENT_LABELS[eventType];
    const bare = stripPrefix && eventType.startsWith(stripPrefix) ? eventType.slice(stripPrefix.length) : eventType;
    return humanizeEventName(bare);
}

// Verbs on a secret's "Recent access" list (server-side access log, no "secret." prefix).
const ACCESS_ACTION_LABELS: Record<string, string> = {
    read: 'Read',
    create: 'Created',
    update: 'Updated',
    rotate: 'Rotated',
    delete: 'Deleted',
    share: 'Shared',
    versions_list: 'Listed versions',
    metadata_read: 'Looked up metadata',
};

export function accessActionLabel(action: string | null | undefined): string {
    if (!action) return '—';
    return ACCESS_ACTION_LABELS[action] ?? EVENT_LABELS[action] ?? humanizeEventName(action);
}
