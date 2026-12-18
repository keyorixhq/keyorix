### Changed

- Oracle-health: eight more fuzz targets (FuzzTLP, FuzzNoREC, FuzzCanaryRouteSweep, FuzzSoakOperationSequence, FuzzConcurrentOpsLinearizable, FuzzStorageIfaceMetamorphicSQLite, FuzzUpgradeMigration, FuzzKeyLifecycleProcess) now have a planted-defect entry, and the Postgres-only cross-replica and upgrade targets have a recorded reason. Test tooling only; no product change.
