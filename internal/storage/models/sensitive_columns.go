package models

// SensitiveColumn names one model field that holds a secret at rest: a password
// or token hash, a ciphertext, or the metadata that decrypts one. Every such field
// is tagged `json:"-"`, so marshalling a raw model (a handler, an export, a log
// line) cannot leak it.
type SensitiveColumn struct {
	Model any    // pointer to the model struct, e.g. &User{}
	Field string // Go field name
}

// SensitiveColumns is the registry of sensitive model fields (F18,
// FABLE-INFOSEC-DATA-1). internal/storage/models
// TestSensitiveColumnsAreNotJSONSerialized marshals each entry with a sentinel
// value and fails if the value or the field name reaches the JSON.
// TestSensitiveColumnRegistryIsComplete walks every table model and fails on a
// string/[]byte field whose name looks secret-bearing (see
// sensitiveColumnCandidate) that is neither registered here nor recorded as not
// sensitive with a reason. What the completeness walk does not catch: a secret in
// a field whose name matches none of those suffixes.
func SensitiveColumns() []SensitiveColumn {
	return []SensitiveColumn{
		{&User{}, "PasswordHash"},
		{&SecretVersion{}, "EncryptedValue"},
		{&SecretVersion{}, "EncryptionMetadata"},
		{&MFASecret{}, "SecretEnc"},
		{&MFASecret{}, "SecretMeta"},
		{&MFARecoveryCode{}, "CodeHash"},
		{&MFAChallenge{}, "TokenHash"},
		{&WebAuthnSession{}, "TokenHash"},
		{&DynamicSecretConfig{}, "AdminDSNEnc"},
		{&DynamicSecretLease{}, "CredentialEnc"},
		{&APIClient{}, "ClientSecret"},
		{&APIClient{}, "EncryptedClientSecret"},
		{&APIToken{}, "Token"},
		{&APIToken{}, "EncryptedToken"},
		{&Session{}, "SessionToken"},
		{&PasswordReset{}, "Token"},
		{&PasswordReset{}, "EncryptedToken"},
		{&PersonalAccessToken{}, "TokenHash"},
		{&SetupToken{}, "TokenHash"},
		{&MachineIdentityCredential{}, "TokenHash"},
		{&PasswordHistory{}, "PasswordHash"},
		{&RecoveryKeyRecord{}, "KeyHash"},
		{&SSOLoginState{}, "CodeVerifier"},
		{&DynamicSecretConfig{}, "AdminDSNMeta"},
		{&DynamicSecretLease{}, "CredentialMeta"},
		{&APIClient{}, "ClientSecretMetadata"},
		{&APIToken{}, "TokenMetadata"},
		{&PasswordReset{}, "TokenMetadata"},
		{&NotificationChannel{}, "URLEnc"},
		{&NotificationChannel{}, "URLMeta"},
		{&TLSCA{}, "IssuerKeyEnc"},
		{&ACMECacheEntry{}, "DataEnc"},
	}
}
