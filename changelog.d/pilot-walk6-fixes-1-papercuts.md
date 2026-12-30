### Fixed
- **`keyorix request review` no longer prints "Resolved ... state=pending" before a refused approve.** The line is printed after the call, with the state the request is in afterwards. Approving your own request (403) now says a different reviewer must resolve it instead of pointing at `request access`, and approving a request that suggested no role (409) says to pass `--role`. The `--role` help now says it is required when the request suggests none.
- **`keyorix user create --setup-link` on a default install explains the missing `credential_delivery.base_url`.** It prints the same explanation `invite send` does, says no account was created and names the next step, instead of a bare "credential_delivery.base_url is required (HTTP 400)".
- **`keyorix-migrate vault` lists items in a stable order.** The plan lines and the JSONL report are sorted by source key; they used to change order between runs on identical input.

### Documentation
- **Stale expiry examples removed.** The `pat create` help example (and `docs/cli-reference.md`) and `docs/migrate-from-vault.md` use a placeholder instead of a fixed date that fails once it is in the past.
