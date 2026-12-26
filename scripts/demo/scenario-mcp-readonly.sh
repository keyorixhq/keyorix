#!/usr/bin/env bash
# scripts/demo/scenario-mcp-readonly.sh — catalogue scenario 10: an AI assistant reads secrets
# through the read-only MCP server.
#
# The assistant (any MCP client - Claude Desktop/Code, an agent framework) talks to
# keyorix-mcp over stdio with the token of an `agent` machine identity (ADR-061 Amendment 1;
# docs/howto-enable-mcp.md). An agent identity holding only project_agent can list secrets and
# read their metadata, but the value is NOT released: the first read is refused and names the
# command that releases it. After the project admin grants project_agent_static_values this
# script plays the client: initialise, list the tools, read one allowed secret, try a secret
# outside the allow-list, try tools that do not exist (rotate / delete / write). Every read is
# audited against the assistant's identity, and the same token cannot write through the REST
# API either - read-only is enforced twice, in the tool surface and by RBAC.
#
#   scenario-mcp-readonly.sh
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/demo/scn-lib.sh
. "$SCRIPT_DIR/scn-lib.sh"
scn_init
MCP="$SCN_REPO_ROOT/bin/keyorix-mcp"
[ -x "$MCP" ] || { echo "bin/keyorix-mcp missing: go build -o bin/keyorix-mcp ./cmd/keyorix-mcp" >&2; exit 1; }

ASSISTANT="ai-assistant-$(date +%H%M%S)"
ALLOWED="default/development/stripe-api-key"
OTHER="default/development/db-password-nope"

reqs="$SCN_CLI_HOME/.mcp-requests"
resp="$SCN_CLI_HOME/.mcp-responses"
INIT='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"demo-agent","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}'

# mcp_run — pipe $reqs through keyorix-mcp with the assistant's token; responses go to $resp.
mcp_run() {
  KEYORIX_URL="$SCN_URL" KEYORIX_TOKEN="$tok" KEYORIX_MCP_ALLOWED_REFS="$ALLOWED" "$MCP" < "$reqs" > "$resp" 2>"$SCN_CLI_HOME/.mcp-stderr" || true
  rm -f "$reqs"
}

# mcp_check MODE — print and judge the responses in $resp. MODE refused: the one read (id 3)
# must be refused as "not released to agents" and carry no value. MODE full: the read works,
# everything else is refused. Exit 0 when the session behaved as expected.
mcp_check() {
  python3 -I - "$resp" "$1" <<'PY'
import json, sys
mode = sys.argv[2]
by_id = {}
for line in open(sys.argv[1]):
    line = line.strip()
    if line:
        m = json.loads(line)
        by_id[m.get("id")] = m

def text(m):
    r = m.get("result") or {}
    c = r.get("content") or []
    return (c[0].get("text") if c else "") or ""

def failed(m):
    return bool(m.get("error")) or bool((m.get("result") or {}).get("isError"))

t3 = text(by_id[3])
if mode == "refused":
    ok = failed(by_id[3]) and "not released to agents" in t3 and "project_agent_static_values" in t3
    first = t3.splitlines()[0] if t3 else str(by_id[3].get("error"))
    print("   read allowed ref        -> %s (%s)" % ("REFUSED" if failed(by_id[3]) else "ALLOWED!", first[:100]))
    for ln in t3.splitlines()[1:]:
        print("      " + ln[:110])
    sys.exit(0 if ok else 1)

tools = [t["name"] for t in by_id[2]["result"]["tools"]]
print("   tools offered to the assistant: " + ", ".join(tools))
ok = True
want_tools = {"keyorix_get_secret", "keyorix_list_secrets"}
if set(tools) != want_tools:
    print("   FAIL: expected exactly %s" % sorted(want_tools)); ok = False
v = t3.strip()
print("   read allowed ref        -> %s... (%d chars, value delivered inside a data envelope)" % (v[:18].replace("\n", " "), len(v)) if v and not failed(by_id[3]) else "   read allowed ref        -> FAILED: %s" % (by_id[3].get("error") or t3))
if failed(by_id[3]) or not v:
    ok = False
for i, label in ((4, "read a ref outside the allow-list"), (5, "rotate"), (6, "delete"), (7, "create")):
    m = by_id[i]
    refused = failed(m)
    why = (m.get("error") or {}).get("message") or text(m)
    print("   %-23s -> %s (%s)" % (label, "REFUSED" if refused else "ALLOWED!", why[:90]))
    ok = ok and refused
sys.exit(0 if ok else 1)
PY
}

scn_step "1/6 least privilege: an agent identity for the assistant (project_agent on the default project only)"
scn_cli_as admin machine create --name "$ASSISTANT" --project default --type agent --classification internal >/dev/null
scn_cli_as admin machine grant-role "$ASSISTANT" --project default --role project_agent >/dev/null
tok="$(scn_cli_as admin machine token issue "$ASSISTANT" --name "${ASSISTANT}-token" --project default --classification internal --expires-in-days 90 | grep -oE 'kx_machine_[A-Za-z0-9_-]+' | head -n 1)"
[ -n "$tok" ] || { scn_fail "no machine token issued"; exit 1; }
scn_ok "$ASSISTANT created (--type agent, role project_agent); the MCP server is further limited to ONE ref: $ALLOWED"

scn_step "2/6 the assistant asks for the value: refused, a value is not released to an agent by default"
printf '%s\n{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"keyorix_get_secret","arguments":{"ref":"%s"}}}\n' "$INIT" "$ALLOWED" > "$reqs"
mcp_run
rc=0
mcp_check refused || rc=$?
rm -f "$resp"
[ "$rc" -eq 0 ] || { scn_fail "an agent identity without project_agent_static_values was not refused the value"; exit 1; }
scn_ok "refused before the grant: the assistant gets the metadata and the release command, never the value"

scn_step "3/6 a project admin releases the values of the project: grant project_agent_static_values"
scn_cli_as admin machine grant-role "$ASSISTANT" --project default --role project_agent_static_values >/dev/null
scn_ok "$ASSISTANT now holds project_agent + project_agent_static_values (every static secret it may read in the project)"

scn_step "4/6 the assistant's MCP session after the grant (stdio JSON-RPC)"
cat > "$reqs" <<EOF
$INIT
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"keyorix_get_secret","arguments":{"ref":"$ALLOWED"}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"keyorix_get_secret","arguments":{"ref":"$OTHER"}}}
{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"keyorix_rotate_secret","arguments":{"ref":"$ALLOWED"}}}
{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"keyorix_delete_secret","arguments":{"ref":"$ALLOWED"}}}
{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"keyorix_create_secret","arguments":{"ref":"default/development/planted","value":"x"}}}
EOF
mcp_run
rc=0
mcp_check full || rc=$?
rm -f "$resp"
[ "$rc" -eq 0 ] || { scn_fail "the MCP session did not behave as a read-only, allow-listed proxy"; exit 1; }
scn_ok "one allowed read; everything else refused; no write/rotate/delete tool exists"

scn_step "5/6 defence in depth: the same token cannot write through the REST API either"
vf="$SCN_CLI_HOME/.mcp-write-value"; ( umask 077; printf 'x' > "$vf" )
out="$(cd "$SCN_REPO_ROOT" && KEYORIX_TOKEN="$tok" "$CLI_BIN" secret create --name planted --from-file "${vf#"$SCN_REPO_ROOT"/}" --project 1 2>&1 || true)"
rm -f "$vf"
printf '   keyorix secret create with the assistant token -> %s\n' "$(printf '%s' "$out" | grep -m1 '^Error' | cut -c1-100)"
printf '%s' "$out" | grep -qE 'HTTP 40[13]|Insufficient permissions|forbidden' || { scn_fail "expected a permission refusal"; exit 1; }
scn_ok "refused by RBAC"

scn_step "6/6 audited as the assistant, not as a person; then one revoke takes everything away"
scn_cli_as admin audit logs --actor-type machine_identity --limit 8 | grep -E "$ASSISTANT|ACTOR" || true
scn_cli_as admin machine revoke "$ASSISTANT" --project default --force >/dev/null
scn_ok "$ASSISTANT revoked"
