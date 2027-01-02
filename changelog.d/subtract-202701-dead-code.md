### Internal
- **Dead code removed (SUBTRACT-202701).** Seven functions and one type with no caller in any module or build tag: `acmecert.Source.Domains`/`DirectoryHost`, `encryptionops.DryRunRotation` (the dry run still goes through `RotateWithConfig`), `dynamictest.ServeMySQLTLS`, `reachcheck.Count`/`Registry.Count`, `resporacle.Classes`, migrate `vaultdiff.Matching`/`Match`.
