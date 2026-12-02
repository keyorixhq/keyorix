### Testing

- FuzzParseResponseXSW now checks, for every response that verifies, an independent encoding/xml count of roots, Assertion, Subject, Conditions, NameID and EncryptedAssertion elements, and replays foreign-namespace, extra-Assertion, EncryptedAssertion, second-root and NameID-comment seeds.
