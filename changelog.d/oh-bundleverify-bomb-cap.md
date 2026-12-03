### Testing

- FuzzBundleDecompressionBounded: its component branch never reached the size cap (the manifest was signed over canonical bytes but written as plain JSON, so every input failed at the signature); fixed, asserts ErrEntryTooLarge past the cap and not at it, and four planted-defect entries.
