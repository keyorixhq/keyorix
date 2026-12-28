- **INV-CORE-stepup-grant-needs-live-session** An MFA step-up grant presented through a
  session is written only while that session is live, checked in the grant's own
  transaction after the insert (ADR-135 D3, FABLE-INFOSEC-RACE-1 D-4 (a), finding C5):
  `bindStepUpGrantToSessionOn` stamps the session (TOTP code, passkey) or, when nothing
  is stamped (recovery code, the login-time grant of a passkey login), re-reads it with
  `LockLiveSession` (`SELECT ... FOR SHARE` on PostgreSQL). A logout or admin force-logout
  that commits while the factor is being checked therefore leaves no grant: either the
  re-check sees the session gone and the transaction rolls back (the step-up is answered
  like a wrong code), or the session end's DELETE queues behind the grant transaction and
  its grant delete then sees the committed grant. Guard: the red/green tests
  `TestStepUp_SessionEndedWhileFactorChecked_NoGrantLeft` (SQLite and PostgreSQL),
  `TestStepUp_SessionEndQueuesBehindGrantTransaction_CrossReplicaPostgres` (two
  independent connections, PostgreSQL), `TestWebAuthnLogins_SessionEndedBeforeGrant_NoGrantLeft`
  and the controls `TestStepUp_RecoveryCodeInLiveSession_GrantsWithoutStamp`,
  `TestWebAuthnLogins_LiveSession_GrantWritten`; class guard
  `TestStepUpGrantInserts_BindTheSessionInTheirTransaction` (`internal/core/guards`). A
  step-up with no session (a PAT or API key) binds nothing.
