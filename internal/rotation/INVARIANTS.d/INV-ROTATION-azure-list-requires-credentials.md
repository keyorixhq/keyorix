- **INV-ROTATION-azure-list-requires-credentials** `AzureAppSecretExecutor.GenerateUpstream` calls
  `addPassword` only after the Graph list reply carried a `passwordCredentials` array (`[]` is valid:
  the app has no secrets); a 200 reply with the member absent or `null` fails the rotation with an
  error and nothing is minted or removed. Why: Graph returns the member for
  `$select=passwordCredentials`, so its absence is not an answer, and treating it as "no secrets"
  rotates without invalidating the old, possibly compromised secrets. Guard: `internal/rotation`
  `TestAzureGenerateUpstream_ListWithoutPasswordCredentialsFailsClosed` (red on the pre-fix code and
  on a mutation that returns an empty list) and oracle `O5/success-on-undecodable-list` in
  `FuzzAzureAppRotateHostileGraph`. **Not covered:** an array whose elements lack `keyId` (skipped as
  before), and the real Graph's behaviour (modelled from its documented contract, not observed).
