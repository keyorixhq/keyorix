# Enable offline update bundles (air-gapped sites)

**What it gives you.** A site with no internet access can still upgrade Keyorix. A signed
update bundle is carried in on removable media, checked offline against keys built into the
`keyorix` program, and staged into a directory you then deploy from. Nothing is downloaded and
nothing phones home. Reference: [AIRGAP_RUNBOOK.md](AIRGAP_RUNBOOK.md) (the whole air-gapped
procedure) and [operator/airgap-bundles.md](operator/airgap-bundles.md) (what a bundle check
refuses and why).

## What enabling takes

**There is no key in `keyorix.yaml` for the bundle commands, and no restart of the server.**
`keyorix bundle ...` is a command-line tool that works on files; the running server is not
involved. What it needs:

| Need | Detail |
|---|---|
| The `keyorix` CLI | On the host where you check bundles. |
| A signed bundle | Produced by the release pipeline and copied in. |
| Pinned keys inside the CLI | `bundle verify` and `bundle import` check the signature against keys embedded in the program. A build with no embedded update key refuses every bundle with `no trusted keys configured for purpose`. Per the project's own air-gap proof ([operations/airgap-proof.md](operations/airgap-proof.md)) the release binaries of v0.97.0 embed no key, so they cannot verify a bundle. Whether the binary you downloaded embeds one: not verified here, run `bundle verify` on a real bundle to find out. |
| A licence token, for `bundle import` only | See below. |
| Air-gapped server build (for the server itself, not for the bundle commands) | The release's `keyorix-server-airgap_linux_amd64` or the image tag `<version>-airgap`. It refuses at startup any option that needs the internet, such as cloud key services or automatic certificates. See the runbook. |

## What needs the licence feature and what does not

| Command | Needs the `airgap_updates` licence feature? |
|---|---|
| `keyorix bundle verify` | **No.** Checks signature, file digests and version rules. Writes nothing. |
| `keyorix bundle import` | **Yes.** Without it, the command refuses. |

So you can always check that a bundle is genuine and intact. Staging it with `import` needs a
licence token that carries the `airgap_updates` feature. How to obtain a token is a matter
between you and Keyorix; this page does not cover it.

## Steps

**1. Check the bundle (no licence needed).** Give it the version you run now, so downgrades and
skipped versions are caught:

```bash
keyorix bundle verify ./update-1.4.0.bundle --installed-version 1.3.2
```

**2. Install the licence token** (validates it and stores it where you say):

```bash
keyorix license install ./license.token --dest /etc/keyorix/license.token
```

**3. Stage the bundle** into an empty directory:

```bash
keyorix bundle import ./update-1.4.0.bundle --dest /var/lib/keyorix/updates \
  --installed-version 1.3.2 --license /etc/keyorix/license.token
```

If the licence is bound to one deployment, add `--deployment-id <id>`. A bundle older than the
CLI is refused as a possible replay; `--allow-older-bundle` overrides that and says so in its
output. A bundle with any entry that is not a listed regular file is refused whole.

**4. Deploy from the staged directory** by the steps of the upgrade drill
([operator/drill-upgrade.md](operator/drill-upgrade.md)); importing only stages files.

Only if you run your own update signing (a site that builds its own bundles): `keyorix trust
keygen --purpose update --key-id <id> --dir <offline-dir>` makes the keypair. Keep the private
half offline; custody rules are in [operations/trust-key-custody.md](operations/trust-key-custody.md).

## Check that it works

* `bundle verify` ends with a success line and a signed release date such as `released:
  2026-12-02T00:00:00Z (10 days ago)`. A bundle over 180 days old also prints a `WARNING:` on
  stderr (a hint your update channel may have stalled).
* Without the licence feature, `bundle import` stops with a refusal that names the feature. That
  is the expected result of step 3 on a host without it, and it leaves `--dest` empty.
* After a successful import, `--dest` holds the bundle's files.

**What was run for this page:** the `--help` output of the commands above and the code of the
licence check (`cli/cmd/bundle.go`, `requireAirgapUpdates`). **Not run: a successful `bundle
verify` or `bundle import`**: no signed bundle and no embedded key were available to the
session that wrote this page, so the success output above is described from the runbook and
the operator page, not observed.

## If you are not an administrator

Ask your Keyorix administrator, and tell them: "Please check update bundle `<file>` with
`keyorix bundle verify --installed-version <our version>`, and tell me whether our `keyorix`
binary embeds the update key. If we want to stage bundles with `bundle import`, our licence
token must include the `airgap_updates` feature. See docs/howto-enable-airgap-bundles.md."
