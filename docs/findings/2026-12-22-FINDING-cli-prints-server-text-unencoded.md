# FINDING: CLI printed server-supplied text without encoding it for the terminal

**Date:** 2026-12-22
**Component:** `cli/cmd` (print sites across the command files)
**Status:** Fixed (PR #5932, branch `kxsan-2/cli-print-sites-encoded`)
**Regression test:** `TestTerminalText_ProjectListEncodesServerText` `TestTerminalText_GroupRoleTableEncodesServerText` `TestTerminalText_RequestListEncodesServerText` `TestTerminalText_DependencyNoteEncoded` `TestTerminalText_SecretTagsEncoded` `TestTerminalText_DotenvRefusesUnsafeNames` `TestTerminalText_SecretInfoAndDiffEncodeServerText` `TestTerminalText_ForeignFieldsAreEncoded` (`cli/cmd`)
**Severity:** Medium

## Summary

Many `keyorix` commands printed names, descriptions, comments, certificate fields and
messages exactly as the server returned them. These fields hold text written by other
users of the same server, so control characters (ESC, BEL, CR, C1), bidirectional
formatting characters and invalid UTF-8 in them reached the terminal of whoever ran the
command. About 120 sites already used `cliout.SanitizeForTerminal`; roughly 300 did not,
and nothing kept new sites from repeating the pattern.

## Reproduction

`TestTerminalText_ProjectListEncodesServerText` serves a project whose description holds
`ESC[2J`, an OSC title sequence, CR LF and U+202E from an httptest server and runs
`project list`; before the fix those bytes appeared on stdout unchanged.

## Fix

Every string-typed field printed with `fmt` in `cli/cmd` goes through
`cliout.SanitizeForTerminal` (backed by `pkg/textsafety`). Output that must stay byte for
byte (secret values, one-time credentials, dotenv export) carries a
`//textsafety:raw <reason>` marker; `secret export --format dotenv` refuses a name with
control or bidirectional formatting characters instead of writing it raw.
`TestTerminalText_ForeignFieldsAreEncoded` type-checks the package and reports any
unencoded, unmarked string field passed to a `fmt` print call, directly or through `+`,
a slice, a `strings.*` function or a same-package helper (`dashIfEmpty(req.Reason)`, the
access-request reason an approver reads). It does not follow function parameters, loop
variables, struct values handed to a helper, values a helper fetches itself (the
requester's username in `request list`), `fmt.Sprintf` or method calls; those sites are
encoded by hand and pinned by the end-to-end tests listed above.

## Severity

Medium: needs an authenticated user who can write the field, and another user who runs a
command that prints it; the effect depends on the terminal's features.
