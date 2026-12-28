## `admin validate --posture` warns about the Azure Key Vault KEK wrap

**What changes.** With encryption on and `azure-kms` as the key provider or one of its fallbacks,
`keyorix-server admin validate --posture` prints one more line under
`WARN (not counted toward the exit code)`, saying the KEK is wrapped with RSA-OAEP-256 and is not
quantum-resistant. Deviations, informational lines and the exit code are unchanged. Other key
providers print nothing new.

**Who should check.** Scripts that compare the posture output line by line. To remove the warning,
use a key provider with a symmetric wrap (`aws-kms`, `gcp-kms`, `tpm`, `password`, `shamir`);
support for an Azure Managed HSM symmetric key is deferred (ADR-143).
