package backupfmt

// HistoricalReference names one column that references a row which may
// legitimately no longer exist: the row is a historical record (an audit trail,
// a security signal, a snapshot), so it must outlive the row it points at.
// CheckDanglingReferences skips exactly these (table, column) pairs and nothing
// else (#3085); every other reference stays strictly checked.
//
// Adding an entry is a decision, not a convenience: the column must be one a
// purge or delete is NOT allowed to rewrite. A mutable table is cascaded by the
// purge instead (internal/storage/store/local_purge_secret_refs.go), and
// TestSecretReferencesAreClassified fails for a column that is in neither list.
type HistoricalReference struct {
	Table  string
	Column string
	// Parent is the table whose id the column holds: "secret_nodes",
	// "secret_versions" (TestSecretReferencesAreClassified), "users"
	// (TestUserReferencesAreClassified), "projects" or "environments"
	// (TestProjectReferencesAreClassified).
	Parent string
	Why    string
}

var historicalReferences = []HistoricalReference{
	{
		Table: "audit_events", Column: "secret_node_id", Parent: "secret_nodes",
		Why: "audit_events is append-only and hash-chained: a purge must not delete or rewrite an audit row " +
			"(audit-before-disclosure), so the row keeps naming the secret it recorded",
	},
	{
		Table: "anomaly_alerts", Column: "secret_node_id", Parent: "secret_nodes",
		Why: "an anomaly alert is a security signal about who accessed a secret; DeleteAnomalyAlertsBefore keeps an " +
			"unacknowledged alert until someone acts on it, and the row carries its own SecretName so it is " +
			"meaningful after the secret is gone. A purge (which a secrets.manage holder can trigger by " +
			"soft-deleting and shortening retention) must not destroy alerts about that holder's own access",
	},
	{
		Table: "secret_access_logs", Column: "secret_node_id", Parent: "secret_nodes",
		Why: "secret_access_logs is the append-only, exported record of who read which secret and when; it has no " +
			"retention purge of its own, so a secret purge must not be what silently destroys it",
	},
	{
		Table: "secret_access_logs", Column: "secret_version_id", Parent: "secret_versions",
		Why: "same record as secret_access_logs.secret_node_id: the version a read touched stays named after the " +
			"ciphertext-bearing version row is purged",
	},
	{
		Table: "access_review_items", Column: "secret_id", Parent: "secret_nodes",
		Why: "an access-review item is a snapshot of the grants at the time the campaign opened, kept for the " +
			"recertification record. It is not immutable forever: DeleteClosedAccessReviewsBefore removes the items " +
			"of a closed campaign on the campaign's own retention window. A secret purge must not shorten that " +
			"window, so the item keeps naming a secret that may have been purged",
	},
	{
		Table: "access_review_items", Column: "environment_id", Parent: "environments",
		Why: "same snapshot as access_review_items.secret_id: the item records the environment an environment-scoped " +
			"grant covered when the campaign opened. A project purge keeps the campaign as history " +
			"(access_review_campaigns.project_id) and purges the project's environments in the same retention run; the " +
			"item has no project_id, so it outlives them until DeleteClosedAccessReviewsBefore removes it. The same holds " +
			"when an environment is deleted and purged on its own (ENV-PURGE-REFS-1): the campaign is a record of " +
			"what was reviewed, so the environment purge keeps its items. A restore never issues the purged id to a " +
			"new environment (server/admin restore_historical_id_floor.go)",
	},
	// Columns that keep naming a user after PurgeDeletedUsersBefore removed it.
	// Every other users reference is deleted with the user
	// (store.UserPurgeCascades and the purge's own statements).
	{
		Table: "audit_events", Column: "user_id", Parent: "users",
		Why: "audit_events is append-only and hash-chained: a user purge must not delete or rewrite the audit rows " +
			"of what that user did; audit retention is the only thing that removes them",
	},
	{
		Table: "api_call_logs", Column: "user_id", Parent: "users",
		Why: "an API call log row is a record of a request that was made; a user purge must not shorten the life " +
			"of the request log",
	},
	{
		Table: "break_glass_activations", Column: "user_id", Parent: "users",
		Why: "a break-glass activation is reviewed after the fact (ADR-112) and DeleteExpiredBreakGlassBefore owns " +
			"its lifetime; purging the user who used emergency access must not destroy the record under review",
	},
	{
		Table: "access_request_approvals", Column: "approver_id", Parent: "users",
		Why: "an approval is one sign-off on SOMEONE ELSE's request (N-of-M dual control); deleting it with the " +
			"approver would change the approval count of a live request. It goes with its request",
	},
	{
		Table: "secret_version_comments", Column: "user_id", Parent: "users",
		Why: "a version comment is part of the secret's change record and carries its own Username snapshot; it " +
			"lives and dies with the secret (store.SecretPurgeCascades)",
	},
	// Columns that keep naming a project after PurgeDeletedProjectsBefore removed
	// it. Every other projects reference is deleted, cleared or swept with the
	// project (store.ProjectPurgeCascades, ProjectPurgeNullifies and the purge's
	// own statements).
	{
		Table: "audit_events", Column: "project_id", Parent: "projects",
		Why: "audit_events is append-only and hash-chained: a project purge must not delete or rewrite the audit rows " +
			"of what happened in that project; audit retention is the only thing that removes them",
	},
	{
		Table: "break_glass_activations", Column: "project_id", Parent: "projects",
		Why: "a break-glass activation is reviewed after the fact (ADR-112) and DeleteExpiredBreakGlassBefore owns " +
			"its lifetime; purging the project the emergency access was used in must not destroy the record under review",
	},
	{
		Table: "access_review_campaigns", Column: "project_id", Parent: "projects",
		Why: "a campaign is the recertification evidence that a review was performed (ISO 27001 A.5.18) and " +
			"DeleteClosedAccessReviewsBefore owns its retention window; a project purge must not shorten it. " +
			"Its items already keep naming purged secrets for the same reason",
	},
	{
		Table: "machine_identities", Column: "project_id", Parent: "projects",
		Why: "a machine identity is a principal that audit rows and attribution columns across the schema name, and it may " +
			"hold live roles in other projects (a project soft-delete suspends only identities with none), so " +
			"deleting it with its home project would silently revoke that access. The purge already removes its " +
			"grants in the purged project (machine_identity_roles.project_id). A restore never issues the purged id to a new " +
			"project: it raises the projects id counter past every id a historical column still names " +
			"(server/admin restore_historical_id_floor.go), so no new project inherits the identity",
	},
	{
		Table: "connector_project_bindings", Column: "project_id", Parent: "projects",
		Why: "the binding pins a connector to a project by id and boot treats a pin to a project that no longer exists " +
			"as a fail-closed problem the operator must resolve (server/wire_connect.go). Deleting it with the project " +
			"would let the connector silently re-resolve its configured project name at the next boot, onto a " +
			"project recreated under that name",
	},
	{
		Table: "dynamic_secret_leases", Column: "issued_by_user_id", Parent: "users",
		Why: "the issuer of a lease is attribution for the agent access view (ADR-061 A1 §4), kept with the lease " +
			"record. It is not an authority grant: revoke-own also needs the random lease id (returned only to its " +
			"issuer) and only removes access, so a reused user id gains nothing; nullifying it would erase who issued " +
			"the credential",
	},
	{
		Table: "machine_identity_credentials", Column: "issued_by_user_id", Parent: "users",
		Why: "the human issuer of a machine token (REDTEAM D-4) is attribution for the offboarding view, kept with " +
			"the credential record. Nothing reads it to grant or refuse access; nullifying it would hide which " +
			"tokens a removed person left behind",
	},
}

// HistoricalReferences returns the columns CheckDanglingReferences skips.
func HistoricalReferences() []HistoricalReference {
	return append([]HistoricalReference(nil), historicalReferences...)
}

func isHistoricalReference(table, column string) bool {
	for _, h := range historicalReferences {
		if h.Table == table && h.Column == column {
			return true
		}
	}
	return false
}
