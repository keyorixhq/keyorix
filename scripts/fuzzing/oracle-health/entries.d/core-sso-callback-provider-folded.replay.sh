#!/usr/bin/env bash
# Writes the replay corpus of the core-sso-callback-provider-folded entry into $1
# (internal/core's testdata/fuzz/FuzzCompleteSSOTokenEndpoint). Arguments of the
# fuzz func: callbackProvider, rowProvider, state string, rowExpiresIn int64,
# status uint16, ctype string, body []byte. Each input is the valid login except
# for a callback provider name that only matches "okta" after case folding or
# trimming. The valid id_token is read from the harness (ssoFuzzValidToken) so the
# input follows it when it is regenerated. Runs from the repo root of the copy.
set -eu
dest=$1
src=internal/core/sso_token_endpoint_fuzz_test.go
tok=$(sed -n '/^const ssoFuzzValidToken = /,/^$/p' "$src" | grep -o '"[^"]*"' | tr -d '"\n')
[ -n "$tok" ] || { echo "replay: ssoFuzzValidToken not found in $src" >&2; exit 1; }
body='{\"access_token\":\"at\",\"token_type\":\"Bearer\",\"expires_in\":3600,\"id_token\":\"'"$tok"'\"}'
n=0
for prov in 'OKTA' 'Okta' ' okta' 'okta\t'; do
	n=$((n + 1))
	printf 'go test fuzz v1\nstring("%s")\nstring("okta")\nstring("state-issued")\nint64(300)\nuint16(0)\nstring("application/json")\n[]byte("%s")\n' \
		"$prov" "$body" >"$dest/orh-provider-folded-$n"
done
echo "replay: wrote $n inputs to $dest" >&2
