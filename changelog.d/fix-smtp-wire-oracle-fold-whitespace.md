### Testing

- The setup-link MIME and SMTP wire fuzzers (M3 address check) no longer fail when go-mail folds the To line inside a quoted local part that holds a run of spaces and Go's `net/textproto` reader joins the fold with a single space. The header is RFC 5322 correct and the SMTP envelope carries the exact address; only a folded To line whose address differs from the recipient in whitespace alone is waived, and the crasher is pinned as a seed (fuzz-corpus#229).
