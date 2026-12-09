### Testing

- The release dry run (`release-dry-run.yml`) now generates two throwaway public trust keys for `make release`, so the dry run keeps working once `make release` refuses a build without an update key and a license key. No production key or private key material is involved.
