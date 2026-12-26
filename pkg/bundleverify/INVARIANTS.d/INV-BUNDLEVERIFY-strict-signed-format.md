- **INV-BUNDLEVERIFY-strict-signed-format** `manifest.sig` is a `pkg/trust` signature set and is
  checked before the manifest is parsed: a signature naming an algorithm this binary does not
  implement refuses the bundle, a bad signature or an algorithm mismatch by a trusted key refuses
  it even beside a valid one, an untrusted or expired key counts for nothing, and at least one
  signature must verify; a bare signature is refused. `manifest.json` must carry `"format": 1`,
  `"product": "keyorix"` and a `server_variant` of `standard` or `airgap`, and is decoded
  strictly (another format, an unknown field, the old `key_id`, a repeated field, a case-folded
  name or trailing data is `ErrManifestFormat`). `Import` requires `ImportOptions.ServerVariant`
  and refuses a bundle for the other variant before anything is staged (`ErrWrongServerVariant`).
  Why: INFOSEC-SIGN-FORMAT-1 (FABLE-INFOSEC-SUPPLY-1 D3 a). Guard:
  `pkg/bundleverify/signed_format_test.go:TestVerify_ManifestFormatIsStrict`,
  `TestVerify_SignatureSetPolicy`, `TestImport_ServerVariantMustMatch`,
  `format_wire_test.go:TestVerify_StrictManifestOnTheWire`. Does NOT check `Extract`, which
  applies no server-variant check (its callers are not the import path).
