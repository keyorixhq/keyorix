## SAML: an assertion with several different e-mail addresses is refused

**What changed.** Before, when a SAML assertion carried more than one value in the e-mail
attribute (several attributes with the configured e-mail name, or one attribute with several
values), Keyorix silently used one of them, chosen by the order the IdP wrote the attributes in.
With `sso.providers[].trust_asserted_email` that order decided which account the login linked to. Keyorix now
refuses the login when those values name two different addresses (compared after Unicode NFC
normalisation and lower case). Values that differ only in case, Unicode form or surrounding
blanks are one address and stay accepted. The refusal applies to every login of that assertion,
also when the account is found by the NameID.

**What you see.** The browser gets the usual generic "invalid SAML response" error. The server
log says why, without the addresses:

```
saml: provider "<name>": response refused: saml: assertion carries several distinct email values (after NFC and lower case) in its email attributes; the IdP must send one address
```

**What to do if your IdP sends several addresses.** Fix it on the IdP side, so that the attribute
Keyorix reads as the e-mail (`sso.providers[].saml.email_attribute`, by default
`http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress`) carries exactly one address:

- Map the e-mail claim to a single-valued source attribute (the primary address, for example the
  user principal name or the `mail` attribute), not to a multi-valued one such as proxy
  addresses or aliases.
- Remove duplicate claim rules that emit the e-mail attribute twice from different sources.
- If the IdP must keep sending the other addresses, send them under another attribute name and
  leave the e-mail attribute with the primary address only.

Check with your IdP's SAML tracer (or the browser's SAML developer tools) that the assertion has
one `Attribute` with that name and one `AttributeValue` in it, then retry the login.
