### Security

- SSO and SAML sign-in is now bound to the browser that began it: Begin sets a short-lived HttpOnly `kx_sso_bind` cookie holding the login state, and the OIDC callback and SAML ACS refuse a request without it before the state is consumed. This closes login CSRF (an attacker making a victim's browser finish the attacker's own sign-in). A sign-in finished in another browser must be started again; SAML behind plain HTTP now fails closed (see the upgrade note)
