- **INV-VAULTSOURCE-walk-lists-bounded** One `vaultsource.Client.Walk` issues at most
  `maxWalkLists` (100,000) folder LISTs in total; past it `Walk` returns an error that names the
  source and the limit and carries no server-supplied path. Why: `maxWalkDepth` bounds depth but
  not breadth, so a hostile or broken Vault that lists two folders at every level describes a tree
  of about 2^64 folders, i.e. unbounded requests. The shared counter is incremented before each
  LIST. Guard: `TestWalk_BreadthCapped` (vault_breadth_test.go) serves two folders at every level
  and asserts `Walk` stops with the folder-limit error after at most `maxWalkLists` LISTs.
