### Testing
- **`FuzzMachineTokenHostileServer` no longer reports a non-2xx `message` printed by the CLI as a leak.** A failing command prints the server's `message` by contract, so the O7 no-leakage oracle now ignores exactly that string when it carries the canary; the canary from any other field, from a 2xx body, or a credential the CLI sent still fails the run.
