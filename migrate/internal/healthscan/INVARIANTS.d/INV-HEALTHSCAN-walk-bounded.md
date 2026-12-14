- **INV-HEALTHSCAN-walk-bounded** Every walk or per-name loop in `healthscan` that follows
  structure the Vault supplies (KV folder recursion, role/user/policy/mount lists) counts its
  requests on one `walkBound` and stops at `maxWalkDepth` (64), `maxWalkLists` (100,000) and
  `maxWalkRequests` (200,000), the same names and numbers as `vaultsource`
  (INV-VAULTSOURCE-walk-depth-bounded and its siblings). A registered check that hits a bound
  reports a `NotChecked` entry whose reason names the bound ("tree too deep/large: ... bound
  maxWalkDepth = 64"); it never reports a truncated result as complete, never aborts the scan,
  and the plan-access readers return a `*WalkBoundError`. Why: `walkKVv2Metadata` was bounded
  only by `maxKVLeavesInspected`, which drops only for a leaf with a parseable `updated_time`,
  so a fake Vault answering every LIST with `{"keys":["s/"]}` was followed 5,000 levels deep and
  a server that never stops grew the stack without bound; the role, user and policy loops
  counted only successful reads, so a server answering 404 to every name was never stopped
  (SESSION-MIGRATE-HOSTILE-SOURCE-1 section 4). Guard:
  `TestCheckSecretStaleness_EndlessFolderTreeFailsClosedAtDepth`,
  `TestEveryServerDrivenLoopStopsAtRequestBound`, `TestWalkBound_Counters`
  (walk_hostile_depth_test.go, walk_bound_test.go); new loops are caught by
  `TestVaultListingLoopsGoThroughSharedBound`, and the numbers are tied to vaultsource by
  `TestWalkBoundsMirrorVaultsource` (walk_guard_test.go). Not covered: mutual recursion and a
  loop that reaches the network only through a helper (the guard's doc comment says so).
