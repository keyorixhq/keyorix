### Testing
- The stream oracles for the yaml decoder entry no longer compare chunkings of a stream that starts with two byte-order marks: yaml/v4 v4.0.0 drops the first byte after the first line break on a whole-buffer read but not on a one-byte read (fuzz-corpus#515). A pin test fails when upstream fixes it; the midstream check and all other input are still compared.
