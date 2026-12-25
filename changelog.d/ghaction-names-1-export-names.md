### Fixed
- **The bundled GitHub Action works with its documented inputs.** `keyorix secret export` (and `secret import`, `secret bulk-rotate`/`bulk-rename`/`bulk-delete`, `secret get`/`delete --name`) now take `--project` and `--env`/`--environment` as a name or a numeric ID, like `secret list`, `run` and `machine create`; a value made only of digits is an ID. Previously the Action's default and documented name inputs failed with exit 2 ("must be an integer"). The Action also now fails when `keyorix secret export` fails, instead of succeeding with no secrets (#6096).

### Testing
- **Pinned the Action's `secret export` call line.** `integrations/github-action/test/entrypoint_call_line_test.sh` runs `entrypoint.sh` against a fake `keyorix` and asserts the argv for names, ids, defaults, missing inputs and export failure (#6096).
