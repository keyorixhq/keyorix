# Comment-cited docs paths that do not exist, on purpose

One file per exception, named after the path with `/` written as `__` and `*` as `STAR`
(`docs/fuzz/X.md` -> `docs__fuzz__X.md.tsv`), holding one `path<TAB>reason` row. The loader in
`code_comment_doc_refs_test.go` rejects a file whose name does not match its path, so two PRs
adding different exceptions never touch the same file. A row no comment needs is an error.
