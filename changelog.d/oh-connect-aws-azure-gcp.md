### Testing

- ### Testing
- FuzzAWSSMConnectorResponse now asserts that a 2xx other than 200 is refused, that a body over the response cap is refused, and that response text never reaches the returned error. Fifteen oracle-health plants (egress parity and rebinding for aws/azure/vault, bare transports, response handling for aws/azure/gcp) are DETECTED.
