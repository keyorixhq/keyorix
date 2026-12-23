### Fixed

- `keyorix secret import --decrypt-with` no longer panics on an encrypted export whose nonce is not 12 bytes; it returns a normal error (#5657).
