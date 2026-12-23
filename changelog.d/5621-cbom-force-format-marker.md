### Fixed

- `keyorix crypto inventory --format cbom --force` now replaces an existing file only when the 200 body is a CycloneDX object (`bomFormat` equal to `CycloneDX` and a non-empty `specVersion`); any other JSON object (`{}`, an error envelope) is refused, the existing file is kept and the command exits non-zero (#5621).
