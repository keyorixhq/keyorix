### Security

- The k8ssync fetcher no longer puts server-controlled text into the errors it returns for a failed request: a redirect target (host, path, query) and net/http's malformed-status and malformed-response texts were echoed through the wrapped http.Client error (KFZ-2026-181, rule #4062). Transport failures now carry a fixed message; errors.Is(err, ErrTimeout), ErrUnreachable and context errors still work.
