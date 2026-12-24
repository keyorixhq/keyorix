# ADR-900: sample text for the quote checker's self test

Not an ADR. `sm-check.py --self-test` reads this file to check that a quote is
accepted only verbatim and only under the heading it names.

## Context

Tokens exist.

## Decision

A revoked token is **denied** on the
next request.

## Addendum

### Decision

Expiry is lazy.
