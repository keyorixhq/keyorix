// Audit event labels: Projects, users, invitations.
// Group module of EVENT_LABELS (see ./index.ts for where a new event goes).

export const PROJECTS_USERS_LABELS: Readonly<Record<string, string>> = {
    'project.created': 'Project created',
    'project.updated': 'Project updated',
    'project.keep_versions_changed': 'Project version limit changed',
    'project.deleted': 'Project deleted',
    'project.restored': 'Project restored',
    'user.created': 'User created',
    'user.updated': 'User updated',
    'user.deleted': 'User deleted',
    'user.restored': 'User restored',
    'invitation.created': 'Invitation sent',
    'invitation.accepted': 'Invitation accepted',
    'invitation.revoked': 'Invitation revoked',
    'invitation.accept_signed_in': 'Invitation accepted by a signed-in user',
    'invitation.accept_failed': 'Invitation accept failed',
    'invitation.accept_race_reverted': 'Invitation accept undone: invitation was revoked meanwhile',
    'invitation.accept_race_revoke_failed': 'Invitation accept could not be undone: manual cleanup needed',
    'invitation.accept_orphaned_account_cleanup_failed':
        'Account from a failed invitation not removed: manual cleanup needed',
    'membership.invited': 'Member invited',
    'membership.activated': 'Membership activated',
    'membership.activation_reverted': 'Membership activation undone',
    'membership.activation_race_revert_failed': 'Membership activation could not be undone: manual cleanup needed',
    'user.deactivation_cleanup_failed': "Deactivated user's sessions or tokens not all revoked",
    'user.password_change_pat_revoke_failed': 'Access tokens not revoked after a password change',
};
