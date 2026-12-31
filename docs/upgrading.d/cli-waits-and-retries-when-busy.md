## The CLI waits and retries on 429 and on 503 with Retry-After

**What changes.** `keyorix` used to fail at once when the server answered 429 (too many
requests) or 503 with a `Retry-After` header. It now waits and sends the request again, at
most 3 times, at most 20 seconds per wait and 30 seconds in all, honouring `Retry-After`
(seconds or an HTTP date) and adding a little jitter. Each wait is announced on stderr with
its length (`keyorix: the server is busy (HTTP 429); waiting 2s before retry 1 of 3 ...`);
stdout is not touched and Ctrl-C ends a wait at once.

What is repeated: every request after a 429 (the server refused it before doing any work);
reads after a 503; a request that changes something after a 503 only for the fixed
"authorization/authentication temporarily unavailable" answers, which the server gives before
it runs the request. Never repeated: a 503 `storage_unavailable` on a request that changes
something (the server also gives it when it cannot tell whether a commit landed, so the change
may have been applied), the audit-refusal 503 (`audit_unavailable`), the partly-applied 503
(`MutationPartiallyApplied`), the SQLite "temporarily busy" 503, and any login, MFA or
password call. When the retries run out, or the
server asks for a longer wait than the bounds allow, the last answer is reported as before
and the exit code is the same as it was.

**Who is affected.** Scripts that hit a rate limit or a busy server: a command can now take up
to about 30 seconds longer before it fails, and prints the waiting line on stderr.

**What to do.** Nothing, unless a script must fail at once: set `KEYORIX_NO_RETRY=1` in its
environment (any value except empty, `0` or `false`). A script that parses stderr should
expect the extra line; one that reads stdout sees no change.
