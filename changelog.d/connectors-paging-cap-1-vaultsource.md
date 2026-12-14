### Security
- **`keyorix-migrate` Vault import no longer lists an unbounded number of folders.** The existing depth cap did not bound breadth: a server listing two folders per level describes about 2^64 folders. `Walk` now stops after 100,000 folders with an error that names the limit and carries no server-supplied text. Guarded by `TestWalk_BreadthCapped` (`migrate/internal/vaultsource`).
