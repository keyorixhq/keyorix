### Changed
- **The PostgreSQL leg of the shared fuzz worlds resets between inputs with per-table `DELETE` instead of `TRUNCATE ... CASCADE`.** `fuzzworld.World.Reset` leaves the same observable state (empty tables, unchanged sequences); it falls back to `TRUNCATE ... CASCADE` if a `DELETE` fails and runs `TRUNCATE` every 512th reset to reclaim space. Test infrastructure only.
