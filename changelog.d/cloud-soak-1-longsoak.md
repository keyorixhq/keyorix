### Testing
- **Two-week endurance soak kit (`scripts/longsoak/`).** Installs one server with
  PostgreSQL on the same host (the shipped unit unchanged, TLS on 443, auto-updates
  off), drives it from another machine at a constant, seeded request mix with a
  client-side ledger, samples the server and the database once a minute, verifies
  every acknowledged write and the audit chain while the server keeps serving, and
  reports growth per day and per million requests (data-driven growth kept apart
  from quantities that must stay flat), start-versus-end server latency, gaps and
  the daily audit checkpoint and weekly re-walk, and counts the traffic between
  the generator and the server with a 14-day projection. `trial.sh` rehearses the whole run
  in about 100 minutes on one machine. Endurance only: no performance figure is
  claimed.
