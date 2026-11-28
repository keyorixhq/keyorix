- **INV-CORE-volume-rules-read-class** The volume rules (`frequency_spike`,
  `cumulative_rate`) count the same action class in their window and in their baseline:
  value reads only (action `read`, `readLogs` / `countBaselineAccesses`). Value-less rows
  (`create`, `update`, `rotate`, `delete`, `versions_list`, `metadata_read`) count toward
  neither, so they can neither trip a volume alert nor raise the `dailyAvg` bar a read burst
  must clear. `knownIPs`/`knownUsers` still learn from every action (the per-access rules
  are not volume rules). Why: #4808 made the window reads-only while `dailyAvg` still
  counted every row, so a stream of lookups disabled `cumulative_rate` and inflated the
  spike threshold (REVIEW-4829-DEEP-1 MEDIUM-1). Guard: `anomaly_read_class_test.go`
  `TestFrequencySpike_CountsReadsOnly`, `TestCumulativeRate_CountsReadsOnly`,
  `TestVolumeRules_BaselineCountsReadsOnly`, `TestBuildBaseline_DailyAvgCountsReadsOnly`.
  **Not covered**: a new value-disclosing access action must be written as `read` (or added
  to `accessActionRead`'s class) to count; nothing enumerates the actions written.
