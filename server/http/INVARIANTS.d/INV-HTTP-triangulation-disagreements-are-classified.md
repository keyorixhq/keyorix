- **INV-HTTP-triangulation-disagreements-are-classified** Every pairwise disagreement between the ADR
  temporal-claim table, the intended and reviewed auth models, the committed learned snapshot with its
  reviewed properties, and the formal-model text has a row in `docs/fuzzing/triangulation-allow.d/` with a
  class and a reason, and every row names a disagreement that still exists. A new difference between two
  descriptions of the auth machinery therefore cannot appear unread, and a resolved one cannot linger as
  an excuse. Why: TRIANGLE1 (the four descriptions were each checked against the code, never against
  each other). Guard: `TestTriangulate_NoUnlistedDisagreement` (red proof `TestTriangulate_LintFailsOnNewDisagreement`,
  `scripts/fuzzing/triangulate` `TestLint`), the reviewed model and the learned
  machine agree outright, so that pair has no rows: `TestTriangulate_ReviewedVsLearnedAgree`. Not covered: that a class is right (it is a
  reading of code), anything the learner never reached, time, and the truth of the formal models (TLC and
  z3 are not run).
