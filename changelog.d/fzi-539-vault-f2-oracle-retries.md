### Changed
- **The Vault source fuzz target's mount-lookup guard no longer counts a 429/503 answer that the client's retry transport re-sends as a second lookup.** Only the test oracle changed; `vaultsource` behaviour is unchanged and a real second lookup is still reported.
