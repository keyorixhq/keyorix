### Testing

- The `migrate` hostile-server fuzz harness builds a program's mutated JSON body once per run instead of once per request, so a gzip-bomb response no longer charges the fake server's own allocation to the scanner under test (`FuzzHealthscanHostileVault` O4 false positive).
