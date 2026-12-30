- **INV-CORE-grant-sod-check-sees-committed-role-widening** A direct role grant to a group
  member (`AssignUserRole`) whose separation-of-duties check runs after a widening of that
  role (`AssignPermissionToRole`) committed judges the WIDENED role: if the new permission
  completes a policy together with what the member holds through a group, the grant is
  refused, and two replicas granting the same role concurrently never leave the member
  holding it twice. Why: RACE-DUALCONTROL-1, item 3. The grant's checks read the role's
  permission bundle, and a widening racing them must never let a grant that started after
  it commit on the old bundle. Guard: `TestGrantRace_CrossReplicaPostgres` entries
  `sod-widening-vs-grant` and `sod-double-grant-after-widening`
  (`grant_race_entry_role_widening_sod_test.go`), all six interleavings on Postgres.
  **Not covered**: the widening itself runs no separation-of-duties check against the
  role's existing human holders, so a grant that committed BEFORE the widening becomes
  toxic when the widening lands (a sequential gap, not a race; tracked as a RACE-DUALCONTROL-1
  leftover). The agent half (`requireAgentRoleNotAdministrative`) is AGENT-GATE-TAILS-1's.
<!-- section: Atomicity / transactions -->
