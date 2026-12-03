### Testing

- Upgrade fuzz targets check that folded identity columns written by the upgrade (roles, groups, users username and email, projects) equal the fold of their source, with oracle-health plants for a backfill that selects nothing or stores the unfolded value (all tables, or projects only).
