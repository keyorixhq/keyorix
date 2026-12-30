### Testing

- `admin restore --anchor-dir`: tests pin that a lower foreign-key anchor never hides a higher one, that a malformed audit seal record in the archive is refused, and that a seal record with a forged MAC is refused before anything is installed (SQLite and PostgreSQL).
