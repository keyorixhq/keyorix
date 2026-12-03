### Security

- A malformed reply from a database target of a dynamic-secret backend or an auto-rotation backend already comes back as an error that names the backend and the operation, never as a crash of the server. A new test now keeps that true for future changes: every place in these backends that hands a target's reply to a database client library must be covered by that error handling, and a new database client call outside the covered backends fails the build (#4133).
