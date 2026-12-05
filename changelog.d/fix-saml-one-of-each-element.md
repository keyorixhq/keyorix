### Security

- SAML login refuses a response that holds more than one element named Assertion, Subject, Conditions or NameID anywhere in the document (any namespace, any depth), not only at the positions the library binds. An extra one nested in ds:SignatureValue, Advice or an extension element was inert but accepted (KFZ-2026-202, defence in depth).
