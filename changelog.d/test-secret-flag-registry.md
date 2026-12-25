### Testing
- **CLI secret flags: registry guard over the whole command tree.** `TestSecretFlagRegistry` walks every command, root persistent flags included, and fails a secret-looking string flag (name or INSECURE help text) that is neither refused in `refusedSecretFlags` nor reviewed with a reason. No behaviour change.
