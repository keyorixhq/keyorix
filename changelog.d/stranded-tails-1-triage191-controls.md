### Testing

- faultops: the TRIAGE-191 reproduction's sticky-EIO control now discriminates. It
  requires the auth middleware's own 503 and fixed message, and a second case (a fault
  past the cache-hit liveness read) shows that a refusal from a later layer does not carry
  that message, so a fail-open middleware can no longer pass it. The GREEN reach check also
  fails unless the seed reproduced the #191 shape (evaluated, fired on the liveness read,
  reported success). Tests only; no product change.
