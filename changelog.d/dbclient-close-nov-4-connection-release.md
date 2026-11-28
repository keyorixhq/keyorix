### Security

- When a malformed server reply from a MySQL target of a dynamic-secret backend or an auto-rotation backend makes the database client fail, the connection to that target is now closed immediately instead of staying open until the target drops it. The same failure is covered by tests for the PostgreSQL, MongoDB and Redis dynamic-secret backends (#4133, #4777).
