# FINDING: CBOM asset IDs that differ only in invalid UTF-8 share one bom-ref

**Date:** 2026-12-22
**Component:** `internal/cryptoinventory` (`inventory.go` — `uniqueAssetIDs`, `cbom.go` — `CBOM`)
**Status:** Fixed (branch `fzi-431/cbom-refs-after-json-encoding`)
**Regression test:** `TestBuildMakesAssetIDsUniqueAfterJSONEncoding`, `TestCBOMRejectsRefsThatCollideAfterJSONEncoding`, `TestRefKeyMatchesJSONRoundTrip` (`internal/cryptoinventory`)
**Severity:** Low

## Summary

An asset ID is built from operator-supplied names (`saml.<provider name>`, `tls.<name>`) and becomes the component `bom-ref`. `uniqueAssetIDs` and the duplicate check in `CBOM()` compared the raw Go strings. The JSON encoder turns each invalid UTF-8 byte into U+FFFD, so two IDs that differed only in invalid bytes passed both checks and were written with the same `bom-ref`, a schema-invalid CBOM. No data leaves the process and nothing is bypassed; the export is wrong, not unsafe.

## Reproduction

`FuzzCBOMOutput` (`internal/cryptoinventory/cbom_fuzz_test.go`) reported `BUILD/C4/asset-duplicated-2` from its Build-level canary path, where two SAML providers get names that are different single invalid bytes. The deterministic form is `TestBuildMakesAssetIDsUniqueAfterJSONEncoding`.

## Fix

Both checks compare IDs through `refKey`, which maps every invalid byte to U+FFFD exactly as the JSON round trip does. `uniqueAssetIDs` renames the later asset (`.2`, `.3`, ...) and warns; `CBOM()` returns the existing duplicate error if a caller hands it such IDs directly.

## Severity

Low. Provider names are plain strings from the configuration (`SSOProviderConfig.Name`, no encoding check in `internal/config`); a YAML or JSON parser normally hands over valid UTF-8, so the trigger needs an unusual config source and no live path producing it was found. The fix is small and local, so it is applied rather than argued away.
