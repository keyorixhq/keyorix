- **INV-HTTP-non-member-observes-no-other-projects-activity** A principal with no membership in
  project P gets the same status, the same body (after masking ids and timestamps), the same list
  sizes and order, and the same error text from a fixed probe script (project and secret lists,
  paginated and searched; get by guessed ids, names and refs; colliding creates; environments;
  dashboard stats; a project-scoped secret audit view; a project-scoped inventory export;
  notifications; B's own create in its own project) whether or not another principal created, renamed,
  deleted, restored, shared, revoked or read in P beforehand. Compared on two stores restored
  from one image. Why: the shadow-model harnesses check each answer against a model; none checks
  that one tenant's activity is invisible to another (KNONINT-1, `docs/fuzzing/noninterference.md`).
  Guard: `TestNonInterference_Seeds`, `TestNonInterference_Sweep` and `FuzzNonInterference`
  (`server/http/noninterference_test.go`); `TestNonInterference_ProbesReachable` fails unless the
  probes that carry the claim (lists, dashboard stats, secret audit, project inventory export, own
  create) answer 2xx to B; the oracle is red-proofed by
  `TestNonInterference_RedProof` (a planted count over all projects, a planted denial text naming a
  project, a planted 403/404 split are each caught under the right class). The deployment-wide
  audit list/search, the global inventory export and user search are gated on a global grant, so
  they are probed as a uniform denial only (a holder of that grant is not a non-member). Not covered: timing,
  wire size, rate limits, anything leaving the process, gRPC and the CLI, PostgreSQL,
  interleaved (concurrent) activity, only two non-member profiles, A is a global admin only.
