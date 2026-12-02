### Security

- When the client library for a PostgreSQL, MongoDB or Redis target of a dynamic-secret backend fails unexpectedly (a panic) while connecting or running a command, or the client library of a PostgreSQL auto-rotation backend panics while connecting, the connection to that target is now closed immediately instead of staying open until the target drops it. This is the same release the MySQL backends already had (#4133, #4831). MongoDB and Redis auto-rotation backends, and PostgreSQL rotation commands, already closed the connection on a panic and are unchanged.
