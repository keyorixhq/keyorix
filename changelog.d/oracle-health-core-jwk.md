### Testing
- **Oracle-health entries for ParseJWK bounds.** Added planted-defect entries for ParseJWK (RSA size and exponent bounds, EC coordinate size). FuzzParseJWK now seeds the bounds and checks that in-bounds RSA keys are accepted.
