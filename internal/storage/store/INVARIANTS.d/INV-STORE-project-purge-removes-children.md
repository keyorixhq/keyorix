- **INV-STORE-project-purge-removes-children** `PurgeDeletedProjectsBefore` deletes,
  in the purge's transaction and re-applying the eligibility predicate, the purged
  project's dynamic-secret leases (by `config_id` of the project's configs and by
  `project_id`) and configs, the setup tokens that accept its invitations
  (`setup_tokens.invitation_id`), its invitations and its memberships. A project
  with a lease in status `active` or `revoke_failed` (matched by `project_id` or
  by a config of the project) is not eligible: the expiry sweep revokes that lease
  through the config's admin DSN, so the project, config and lease stay until the
  lease is finished, and the next purge takes them. The predicate
  (`projectHasNoLiveLease`, correlated `NOT EXISTS`) is applied to the eligible-id
  query, to every child delete and to the final project delete. Why:
  FABLE-INFOSEC-DATA-1 F7. These rows have no `deleted_at`, so nothing removed
  them: the encrypted admin DSN, issued credentials and unaccepted invitation
  tokens of a purged project outlived it indefinitely. Guard:
  `internal/storage/store` `TestPurgeDeletedProjectsBefore_RemovesProjectChildren`
  and `TestPurgeDeletedProjectsBefore_HoldsProjectWithLiveLease` (SQLite, and
  PostgreSQL when `KEYORIX_TEST_PG_DSN` is set). Not covered: other tables keyed
  by `project_id` (access requests, access-review campaigns, notifications,
  rotation policies, connector bindings, machine identities) have no derived
  project-side guard yet.
