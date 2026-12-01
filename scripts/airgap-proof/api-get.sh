#!/bin/sh
# api-get.sh PATH: GET https://localhost:PORT/PATH with the CLI's saved session token (the file
# ~/.config/keyorix/credentials.yaml of the HOME you run it with), trusting the CLI's ca_file.
# Used inside the air-gap proof namespace to read the server's own status endpoints
# (e.g. /api/v1/license/status). The token is read from the file and sent in a header; it is
# never printed.
set -eu
cred="${HOME}/.config/keyorix/credentials.yaml"
url=$(sed -n 's/^server_url: *//p' "$cred" | tr -d '"')
tok=$(sed -n 's/^token: *//p' "$cred" | tr -d '"')
ca=$(sed -n 's/^ca_file: *//p' "$cred" | tr -d '"')
exec curl -fsS --cacert "$ca" -H "Authorization: Bearer $tok" "$url$1"
