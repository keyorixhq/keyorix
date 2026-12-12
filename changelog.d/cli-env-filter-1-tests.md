### Testing

- CLI: `filterSensitiveEnv`, which keeps `KEYORIX_*` credentials out of the child process of `keyorix run`, now has tests: a table (`TestFilterSensitiveEnv`), a real child process whose environment is checked for the secrets, and a check that every `KEYORIX_*` name the CLI sources read is either filtered or listed as deliberately unfiltered. The CSV formula-injection guard `csvSafe` and the terminal-escape stripper for the compliance digest `sanitizeDigestBody` also get table tests.
