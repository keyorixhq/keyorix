### Testing

- The verifierflip license-token oracle now compares the signature set as the set it decodes to, so insignificant JSON whitespace around it no longer reports ACCEPT-DIFFERENT in the mutation-chain fuzzer; a changed key-id, algorithm, signature or payload still does.
