### Testing

- The go-mail render fuzzer (O5 framing) no longer fails on a Subject made of tab-joined pieces with no space. go-mail folds header values at spaces only, so such a word is written as one over-long line, the same known go-mail limit as a single long word (fuzz-corpus#232); a long line that holds a space still fails. The case is pinned as a seed and a finding test.
