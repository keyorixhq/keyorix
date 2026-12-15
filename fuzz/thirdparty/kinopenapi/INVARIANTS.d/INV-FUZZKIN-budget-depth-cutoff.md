- **INV-FUZZKIN-budget-depth-cutoff** The linear resguard budget
  (`testdata/resguard-kinopenapi.json`) is applied to a schema only when its
  bracket nesting depth is at most `budgetMaxDepth` (32); deeper schemas are
  bounded by the O-KIN-2b wall ceiling and the 8 KiB size cap instead. Why:
  kin's VisitJSON on nested `allOf` grows about quadratically with depth
  (2026-12-15: depth 60 = 1123 mallocs against a budget of 1070, 120 = 4950,
  240 = 25 MB in 48 ms), so no `floor + per_byte*size` ceiling fits it: it
  raised a false alert on a 786-byte input, and raising it would stop catching
  amplification on shallow input. Guard: `TestBudgetDepthCutoff` and
  `TestJSONDepth` (`fuzz/thirdparty/kinopenapi`). Does NOT verify that deep
  schemas stay cheap: that is the wall ceiling's job, and the quadratic growth
  itself is tracked as a finding against kin-openapi, not fixed here.
