### Security
- **CI tooling: parse5 8.1.1 and tighter test fixtures.** The root `package-lock.json` pins parse5 8.1.1 through an `overrides` entry (Dependabot alert #60; reached only through the release SBOM generator, not shipped), test fixture RSA keys are 3072 bit, and the fake `gh` in a CI unittest is 0700.
