# Runbook: run the Vault policy differential against a real OpenBao (owner)

Background and the meaning of the verdicts: [vault-diff.md](vault-diff.md). This is the
owner's procedure; the harness was built and tested without ever contacting a real server, so the
first run also checks the harness against the product. Nothing here is started by CI.

The harness WRITES to the server (ACL policies under `sys/policies/acl/vdiff-*`, short-lived
tokens) and needs a token that may do that, so use a throwaway instance only. It refuses a
non-loopback `VAULT_ADDR` unless `VAULTDIFF_ALLOW_REMOTE=1`.

## 1. Start a throwaway OpenBao (single binary, loopback only, isolated zone)

Inside an isolated zone (a container or VM with no route to anything else; the dev server has no
TLS):

```sh
umask 077
work=$(mktemp -d)                       # state lives and dies here
head -c 24 /dev/urandom | base64 | tr -d '=+/' > "$work/root.token"
bao server -dev \
  -dev-listen-address=127.0.0.1:8200 \
  -dev-root-token-id="$(cat "$work/root.token")" &
```

Dev mode keeps storage in memory: it is the intended shape (nothing to clean up, the state
disappears with the process). If you need the state on disk instead (to inspect it after a run),
dev mode cannot do that; use a normal server with `storage "file" { path = "<dir>" }` and
`listener "tcp" { address = "127.0.0.1:8200" tls_disable = true }`, then `bao operator init`
and `unseal`, and mint a token with the policy-write and token-create rights.

Check the exposure before anything else:

```sh
ss -ltn | grep 8200        # must show 127.0.0.1:8200 only, never 0.0.0.0 or [::]
```

HashiCorp Vault works the same way (`vault server -dev ...`). Record the server name and version:
the answers are that version's.

## 2. Check the harness first (about a minute)

```sh
cd migrate
export GOWORK=off VAULT_ADDR=http://127.0.0.1:8200 VAULT_TOKEN="$(cat "$work/root.token")"
go test ./internal/vaultdiff -run 'TestRealServer_AgreesWithLocal' -count=1 -v
go test ./internal/accessplan -run 'TestVaultDiff_SeedsAgainstReference' -count=1 -v
```

1. `TestRealServer_AgreesWithLocal` compares the server with the in-repo evaluator on generated
   sets. A failure is a defect in `vaultdiff/eval.go` (or a version difference): fix the
   evaluator and the doc before trusting any differential result. The wire format of the real
   client is also first exercised here; if it fails with a status or shape error, that is a
   harness bug.
2. `TestVaultDiff_SeedsAgainstReference` runs the hand-case seeds against the server. A
   WIDENS on a seed is a finding (see 4).

## 3. Run the fuzz target for N minutes

One foreground chunk, at most about 8 minutes each, two workers:

```sh
cd migrate
GOWORK=off GOMAXPROCS=2 nice -n 10 go test ./internal/accessplan -run '^$' \
  -fuzz FuzzVaultPolicyDiff -fuzztime 480s -parallel 2 > ../.scratch/vaultdiff-fuzz.txt 2>&1
grep -E '^(--- FAIL|FAIL|panic)|WIDENS' ../.scratch/vaultdiff-fuzz.txt | head
```

Repeat the chunk for N/8 rounds. Each input is one policy set (up to 8 stanzas) and up to 120
probe paths: about 5 requests of setup plus one `sys/capabilities` per input, so expect hundreds
of inputs per second at most, far fewer than the in-repo run.

With `VAULT_ADDR` unset the target and the tests skip with `VAULT_ADDR is unset ...`;
`VAULTDIFF_REF=local` runs the target against the in-repo evaluator (a smoke test of the harness,
not of Vault).

## 4. What to read

- Only WIDENS fails the target. NARROWS (a migrated grant is narrower than Vault allows) is
  expected and is only logged.
- One WIDENS class is currently **quarantined** as a known candidate (a broad glob shadowed by a
  more specific non-deny stanza that lacks the capability; `vaultdiff_known_test.go`): the target
  logs it and continues. Run with `VAULTDIFF_STRICT=1` to make it fail again, which is the way to
  confirm it against the real server: the minimal case is in
  `TestVaultDiff_QuarantinedShadowWidening`, expected server answer `["create"]` on
  `secret/data/team-a/prod/db2` for the policy in that test.
- A failure prints the policy set as HCL and the first widened cell. Minimise it by hand, replay
  three times, then classify (vault-diff.md). **Do not paste the fuzzer's crash input bytes into
  an issue or a registry**: record the file path under `testdata/fuzz/` and its sha256 only.
- Before blaming `accessplan`, re-check the same set with `TestRealServer_AgreesWithLocal`
  style probes on the server: a mismatch between the server and the in-repo evaluator means the
  differential's model of Vault is wrong, not the planner.

## 5. Tear down

```sh
kill %1; rm -rf "$work"         # dev mode: state is gone with the process
```

Leftover `vdiff-*` policies exist only if a run was killed mid-call; they vanish with the
throwaway instance.
