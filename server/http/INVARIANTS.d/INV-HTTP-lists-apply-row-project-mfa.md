- **INV-HTTP-lists-apply-row-project-mfa** A REST list that can return rows of more than one
  project applies the per-project MFA policy (ADR-037) over the projects of the rows it
  would return: when any of them requires MFA and the caller is a session without a
  confirmed second factor, the whole response is 403 `ProjectMFARequired` (no row, no
  filtering), as `GET /secrets/{id}` and the gRPC `ListSecrets` answer for the same secret;
  PATs and machine tokens are exempt, and a lookup fault answers 503. Why: the route gate
  checks MFA at the query's project, which is 0 for an unscoped list, so it never fires
  there (#G17; MFA-LIST-REST-1). Guard: `TestProjectMFA_ListVsGetParity` (thirteen list
  routes through the real router, against the get and gRPC) and
  `server/http/handlers` `TestListProjectMFA_*` (second factor, `project_id` filter,
  project without `require_mfa`, PAT exempt).
