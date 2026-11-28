# FINDING: oapi-codegen/runtime `types.Email` stores the unquoted local part, so quoted addresses do not round-trip

**Date:** 2026-11-28
**Component:** third-party `github.com/oapi-codegen/runtime` (`types/email.go`,
`(*Email).UnmarshalJSON` / `Email.MarshalJSON`), used by the generated CLI client
(`cli/internal/apiclient`) for every `email` field of an API response.
**Status:** **Contained, no Keyorix code change needed.** The fuzz harness tolerates
exactly this class. Upstream report not yet filed (Andrei); keyorix#4797 stays open
until upstream answers.
**Regression test:** `TestUpstreamEmailQuotedLocalPartDoesNotRoundTrip` (`fuzz/thirdparty/oapiruntime`)
**Severity:** Informational (value fidelity of a decoded e-mail address; no memory
safety, no authentication or authorisation decision depends on it).

## Summary

`(*Email).UnmarshalJSON` stores `mail.ParseAddress(s).Address`. For an address with a
quoted local part, `Address` is the UNQUOTED local part, so the stored `Email` is no
longer a valid address as written. `Email.MarshalJSON` re-parses the stored string and
therefore either fails (`ErrValidationEmail`) or silently produces a different address.
A value the library accepted cannot be written back. Library version in this tree:
`oapi-codegen/runtime v1.9.0` (`go.mod`).

## Reproduction

Observed with `json.Unmarshal` then `json.Marshal` on `types.Email` (v1.9.0):

| JSON input | stored `Email` | re-marshal |
|---|---|---|
| `"\"a b\"@example.com"` | `a b@example.com` | error `email: failed to pass regex validation` |
| `"\"a@b\"@x.com"` | `a@b@x.com` | error `email: failed to pass regex validation` |
| `"\" 0\"@0"` | ` 0@0` | `"0@0"` (leading space trimmed: a different address, no error) |

Deterministic tests that pin this: `TestUpstreamEmailQuotedLocalPartDoesNotRoundTrip` and
`TestUpstreamEmailQuotedSpaceLocalPartChangesValue`
(`fuzz/thirdparty/oapiruntime/repro_email_quoted_localpart_test.go`). The third row was
found by the Email round-trip oracle of `FuzzOapiRuntimeEmail` in its first 20 s run.

## Why this is contained

The Email oracle in `fuzz/thirdparty/oapiruntime/oapi_runtime_types_fuzz_test.go`
tolerates exactly the class `emailNeedsQuotedLocalPart` describes (the stored value
does not re-parse as written, or re-parses to a different address, but quoting its
local part yields an address that parses back to exactly the stored value). Any other
marshal failure after a successful unmarshal is still a violation. The two pinned tests
FAIL when upstream changes behaviour; at that point drop `emailNeedsQuotedLocalPart`
from the oracle and delete `repro_email_quoted_localpart_test.go`.

## Follow-up

- File the upstream issue below at github.com/oapi-codegen/runtime (Andrei; outward
  facing, not filed from a session).
- keyorix#4797 stays open until upstream answers. When it is fixed upstream and the pin
  moves, remove the tolerance and the repro file as described above.

## Upstream issue text (paste-ready)

Title: `types.Email: UnmarshalJSON stores the unquoted local part, so a quoted address cannot be marshalled back`

> **Version:** `github.com/oapi-codegen/runtime` v1.9.0, Go 1.27.
>
> `(*Email).UnmarshalJSON` stores `mail.ParseAddress(s).Address`, and
> `Email.MarshalJSON` runs `mail.ParseAddress` on the stored string again. For an address
> whose local part needs quoting, `net/mail` returns the local part UNQUOTED in
> `Address`, so the stored value is not a valid address any more and the second parse
> either fails or yields a different address.
>
> ```go
> package main
>
> import (
> 	"encoding/json"
> 	"fmt"
>
> 	"github.com/oapi-codegen/runtime/types"
> )
>
> func main() {
> 	for _, in := range []string{`"\"a b\"@example.com"`, `"\"a@b\"@x.com"`, `"\" 0\"@0"`} {
> 		var e types.Email
> 		if err := json.Unmarshal([]byte(in), &e); err != nil {
> 			fmt.Printf("in=%s unmarshal error: %v\n", in, err)
> 			continue
> 		}
> 		out, err := json.Marshal(e)
> 		fmt.Printf("in=%s stored=%q marshal=%s err=%v\n", in, string(e), out, err)
> 	}
> }
> ```
>
> Output:
>
> ```
> in="\"a b\"@example.com" stored="a b@example.com" marshal= err=json: error calling MarshalJSON for type *types.Email: email: failed to pass regex validation
> in="\"a@b\"@x.com" stored="a@b@x.com" marshal= err=json: error calling MarshalJSON for type *types.Email: email: failed to pass regex validation
> in="\" 0\"@0" stored=" 0@0" marshal="0@0" err=<nil>
> ```
>
> Expected: a value `UnmarshalJSON` accepted can be marshalled back to the same
> address. Today the first two inputs are accepted and then cannot be written back, and
> the stored value of the second (`a@b@x.com`) is not a single address at all. The third
> is the worst case: no error, but the round trip silently changes the address
> (the leading space of the quoted local part is dropped).
>
> Root cause: `types/email.go` line 42 stores `m.Address` (unquoted local part) and
> `MarshalJSON` (line 19) feeds the stored string back to `mail.ParseAddress`.
>
> Possible fixes: (a) store the original input `s` (after validating it parses) instead
> of `m.Address`, so `MarshalJSON` re-parses the exact text that was accepted; or
> (b) have `MarshalJSON` not re-validate with `ParseAddress` but only check what
> `UnmarshalJSON` established; or (c) reject quoted local parts in `UnmarshalJSON` if
> they are meant to be unsupported, so the type never holds a value it cannot write.
>
> Found by fuzzing the Email marshal/unmarshal round trip (idempotence: a value that
> unmarshals must marshal and unmarshal to the same value). Happy to send a PR for
> whichever option you prefer.
