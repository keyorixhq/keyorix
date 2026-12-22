- **INV-FUZZUTIL-identcanon-red-on-planted-split** `internal/fuzzutil/identcanon` reports
  SPLIT-IDENTITY, POLICY-SHADOW and CROSSED-OBJECT from what a kind's create, lookup and
  by-name operation did, never from the kind's own normalisation function. The oracle is only
  evidence while it is green on a kind whose uniqueness, lookup and policy agree and red on
  each planted disagreement (a case-insensitive lookup over case-sensitive uniqueness, the
  reverse, a policy that matches exactly over a lookup that folds). Why: KCANON-1; names that
  normalise equal must get one uniqueness, lookup and authorisation outcome. Guard:
  `TestOracle_ConsistentKindIsClean`, `TestOracle_PlantedCaseInsensitiveLookupOverCaseSensitiveUniqueness`,
  `TestOracle_PlantedPolicyShadow`, `TestOracle_PlantedCrossedObject`
  (`internal/fuzzutil/identcanon`). Not covered: a kind's rejection reasons, principals that
  hold grants, transports in front of core.
