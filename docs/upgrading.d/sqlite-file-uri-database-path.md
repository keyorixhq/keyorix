## SQLite `storage.database.path` written as an absolute `file:` URI

Earlier releases read `storage.database.path: "file:/data/k.db"` as a path relative to the
config file's directory: the server created and used `<config dir>/file:/data/k.db`, not
`/data/k.db`. This release opens the file the URI names (`/data/k.db`), as SQLite does.

If such a deployment already holds data at the old place, the server and every admin command
now refuse to load the config and print both paths. Nothing is moved automatically. Either:

- **Move the data to the file the URI names.** Stop every server on this data, finish any
  interrupted `admin restore` first (`keyorix-server admin restore --recover` on the old
  release), then move `<config dir>/file:/data/k.db` together with its `-wal` and `-shm` files
  and the `.audit-highwater-witness` file in the same directory to `/data/`, and start the
  server. The witness must move with the database, or the next `admin restore` has no
  rollback mark to compare against.
- **Or keep the old place:** set `storage.database.path` to the plain path the error names
  (`<config dir>/file:/data/k.db`).

Deployments with a plain path, a relative `file:` URI, or no data at the old place are not
affected.
