### Security

- MFA handlers (disable, regenerate recovery codes, activate, step-up, login verify) now answer 400 for a request body with bytes after the first JSON value instead of acting on it.
- Recovery codes are matched with ASCII-only upper-casing: a code typed with U+017F (long s) or another fold character no longer verifies as the stored code.
- Completing a login for an account that disabled MFA after the challenge was issued answers the usual 401 "Code not accepted" instead of 503.
