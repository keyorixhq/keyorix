# FINDING: free-charset resource names accepted control characters

**Date:** 2026-12-22
**Component:** `internal/core` (create and rename paths of secrets, folders, rotation policies, notification channels, dynamic-secret configs, secret templates, rejection reason templates)
**Status:** Fixed (PR #5935, branch `kxsan-2/name-text-boundary`)
**Regression test:** `TestNameText_NotificationChannelRefusesUnsafeNamesKeepsLegacy` `TestNameText_RotationPolicyRefusesUnsafeNamesKeepsLegacy` `TestNameText_SecretTemplateRefusesUnsafeNamesKeepsLegacy` `TestNameText_RejectionReasonTemplateRefusesUnsafeNames` `TestNameText_DynamicSecretConfigRefusesUnsafeNames` `TestNameText_CreateSecretRefusesUnsafeNames` `TestNameText_CreateFolderRefusesUnsafeNames` `TestNameText_BulkRenameSkipsUnsafeNewName` `TestEveryNameEntryPointChecksNameText` (`internal/core`)
**Severity:** Medium

## Summary

Names with no charset of their own were stored as sent. Rotation policy, notification
channel, dynamic-secret config, secret template and rejection reason template names
accepted C0 and C1 control characters (ESC, CR, LF, NUL, TAB, DEL), bidirectional
formatting characters (U+202E, U+2066) and invalid UTF-8. Secret and folder names went
through the address-name normalisation (`identity.NewAddressName`), which already refused
control and bidirectional formatting characters but let invalid UTF-8 through; bulk rename
stored such a name with its invalid bytes replaced by U+FFFD. These names are shown to
other users in the CLI, the web UI and notification emails.

## Reproduction

Each regression test sends every form above to its entry point. On `origin/main`
(6f01f3d77) 59 of those calls returned no error; secret and folder names failed only on
invalid UTF-8.

## Fix

`checkNameText` (`internal/core/name_text.go`, backed by `pkg/textsafety.CheckName`)
runs on the raw name on every create path and on every rename or update that changes the
name. An unsafe name is refused with the path's own validation error, which names the
field and does not repeat the name; it is never rewritten. A row stored earlier keeps its
name and stays editable while the name is unchanged. Secret values are not inspected:
`TestSecretValue_RoundTripsEveryByte` stores all 256 byte values and reads them back
unchanged. `TestEveryNameEntryPointChecksNameText` keeps every core function that stores
one of these names on the check.

## Severity

Medium: needs an authenticated user allowed to create the resource; the names then reach
other users' terminals and mail clients, where the output encoders (CLI, email body) are
the second layer.
