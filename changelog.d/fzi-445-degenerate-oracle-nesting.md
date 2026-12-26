### Testing

- The PKCS#7 degenerate-certificate conformance oracle no longer asserts byte equality of the certificates for input whose nesting is not valid BER (found by fuzzing); the claim is still made for well-formed input.
