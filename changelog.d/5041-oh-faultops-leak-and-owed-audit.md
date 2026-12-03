### Security

- `POST /api/v1/secrets/{id}/rotation/simulate` no longer returns the raw storage error in its `policy_exists` check message; the error goes to the server log.

### Testing

- Injected storage panics and errors now carry data the responses must not echo, and the owed-audit seeds reach the owing path. Five oracle-health plants added.
