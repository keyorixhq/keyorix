### Testing

- Added oracle-health planted-defect entries for the AEAD chunk AAD (index, total), the wipe flag, SecretAAD binding and the pqwrap envelope parser. New FuzzDecryptChunkedMutation applies reorder, splice, truncate and wipe tampers to genuine chunk sets; FuzzParseEnvelope gains one-byte tamper and trailing-byte seeds.
