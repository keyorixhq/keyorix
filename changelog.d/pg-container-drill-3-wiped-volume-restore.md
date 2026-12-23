### Documentation
- **The Compose restore into wiped volumes is now proven in containers.** On the e2e VM, with
  images built from `main`, `docker compose down -v` followed by the restore commands of
  SELF_HOSTING.md section 5, as written, restored the backup on the bundled PostgreSQL 15
  and 16; MFA login, a secret read and the audit chain all checked out afterwards. The
  result is row 6.1.6 and section 6.1a of `pg-pilot-proof.md`. No behaviour changes.
