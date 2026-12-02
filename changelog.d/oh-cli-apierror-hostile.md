### Testing

- FuzzApiError now checks the HTTP status text, the documented 401/403/404 exit-code mapping and that the sanitized server message is shown; 6 oracle-health plants (apiError, hostile-server redirect and size cap), all detected.
