### Testing

- ### Testing
- New FuzzSAMLConditionsBinding signs responses after rewriting their Conditions and asserts Keyorix refuses what its policy forbids (missing or foreign audience, IdP-initiated when disabled, expired or not-yet-valid window), with a positive control. Planted defects in the audience hook and in AllowIDPInitiated are DETECTED.
