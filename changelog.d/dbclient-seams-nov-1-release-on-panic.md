### Security

- When the client library for a PostgreSQL, MongoDB or Redis target of a dynamic-secret backend, or for a PostgreSQL, MongoDB or Redis auto-rotation backend, fails unexpectedly (a panic) while connecting or running a command, the connection to that target is now closed immediately instead of staying open until the target drops it. This is the same release the MySQL backends already had (#4133, #4831).
