- **INV-CORE-project-list-emails-need-users-read** `ProjectListUserEmails`
  (`project_list_emails.go`, behind the `user_email` field of
  `GET /projects/{id}/memberships`) returns a member's email only when the caller
  (user or machine principal, `AuthorizePrincipal`) holds users.read at the project's
  scope, the gate of `GET /projects/{id}/members`; otherwise it returns no emails and the
  field is omitted from the row (the list still answers 200, never a 403). A request with
  no principal id gets no emails. The emails of all rows are read with one batched
  `GetUserBriefsByIDs`, never one query per row, and an authorization or lookup error is
  an error, not a partial answer. Why: MEMBERSHIP-API-FIELDS-1 (the list showed user ids
  only). Guard: `server/http/handlers/membership_list_fields_test.go`
  `TestListProjectMemberships_NoUsersRead_OmitsEmail_MAF1`,
  `TestListProjectMemberships_EmailLookupIsBatched_MAF1`, and through the real router
  `server/http/list_endpoints_query_count_test.go` `TestProjectMemberships_QueryCountDoesNotGrowWithRows`.
  All default-ci. **Not covered**:
  the invitations list repeats `Email` as `invitee_email`; that address was already in
  every invitation row, so it is not gated.
