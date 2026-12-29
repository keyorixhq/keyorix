import { describe, it, expect } from 'vitest';
import { eventLabel } from '../eventLabels';

describe('eventLabel', () => {
    it('labels auth.sso_login_session_failed in plain words', () => {
        expect(eventLabel('auth.sso_login_session_failed')).toBe('SSO login failed: session not created');
    });

    it('labels invitation.accept_signed_in in plain words, not the humanized fallback', () => {
        expect(eventLabel('invitation.accept_signed_in')).toBe('Invitation accepted by a signed-in user');
    });

    it('labels project.environment_seed_failed as a project that came out short of environments', () => {
        expect(eventLabel('project.environment_seed_failed')).toBe(
            'Project created, environments could not be created'
        );
    });

    it('falls back to a humanized name, never a raw identifier', () => {
        expect(eventLabel('widget.frobnicated')).toBe('Widget frobnicated');
    });
});
