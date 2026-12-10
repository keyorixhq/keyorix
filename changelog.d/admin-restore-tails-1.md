### Security

- **A refused `admin restore` leaves an audit record (#5332).** A restore refused once its archive is opened (format, unreadable or unsafe entry, preflight, key unwrap, manifest signature, rotation protocol, rollback protection) appends `admin.restore_refused` with the reason class and the host name, never the error text, to the target's existing audit chain. A target without one (a fresh SQLite path, an empty PostgreSQL database) gets no database for it: the refusal is a single stderr line saying it is not in the audit chain. Refusals of the target itself still write nothing.
