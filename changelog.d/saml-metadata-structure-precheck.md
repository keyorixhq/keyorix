### Security
- **IdP SAML metadata with a DOCTYPE, text before the root, a second root, or any content after the root is now rejected at startup.** `parseIDPMetadata` runs a strict single-root structure check before the XML round-trip validation; previously the parser silently read the first element and ignored the rest.
