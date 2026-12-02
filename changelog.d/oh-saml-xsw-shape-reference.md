### Testing

- FuzzParseResponseXSW now runs an independent encoding/xml shape reference (roots, Assertion, Subject, Conditions, NameID, NameID children and EncryptedAssertion counts) on every response that verifies. TestXSWShapeReference calibrates that reference on the signed response and on injected shapes. The structural-injection seeds are rejected before the reference runs, so they are regression seeds for the reject direction only; only the comment seeds reach the reference.
