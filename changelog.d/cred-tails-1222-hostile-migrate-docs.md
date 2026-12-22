### Testing
- **Migrate hostile-server test helper: the three model errors fixed in the main copy (#5608, #5625, #5646) are fixed here too.** `slow-drip` no longer keeps the frame fault's "incomplete" verdict for the well-framed answer it writes; `enc=br-label` with `frame=cl-too-short` is a complete shorter body; `rst-mid-body` caps its partial body at 32 KB so the reset is always delivered. The two copies stay separate. Test helper only, no product code.

### Documentation
- **The pilot install guide no longer says the Compose restore into wiped volumes is "pending a check".** It passed on PostgreSQL 15 and 16 (PG-CONTAINER-DRILL-3); the guide now points to that section of the PG pilot proof.
