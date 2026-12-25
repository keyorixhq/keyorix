- **INV-ROTATION-unreadable-create-reply** When the create call of a rotation may have created
  the new credential but its reply is unreadable (transport error, truncated or undecodable body,
  5xx, caller context cancelled, or a 2xx reply with no secret text / key material), the executor
  commits nothing, deletes no prior credential and returns an error. A 4xx is a refusal (nothing was
  created) and triggers no cleanup or second listing. Azure (`AzureAppSecretExecutor`): every
  `addPassword` names its secret `keyorix-rotated-<16 random hex>`, a nonce known only to that
  attempt; on an unreadable reply the executor lists the app's secrets and removes ONLY the ones
  whose displayName equals that name, so a prior secret, a concurrent rotation's secret and an
  operator's secret all survive. GCP (`GCPServiceAccountKeyExecutor`): a key has no client-chosen
  marker, so nothing is deleted; the error names the key the reply named, or lists the keys again
  and names every key new since the first listing (one, or all candidates), or says the second
  listing failed or showed no new key. The lookup, removal and second listing run on a 30 s
  context detached from the caller's. Error texts carry names, keyIds and displayNames only, never
  secret text or key material; every text wraps the create error. A GCP key name taken from an IAM
  reply (server-controlled) is never echoed: the text shows our own service-account name plus the
  letters-and-digits key id, or a fixed placeholder when the name has no such id (`gcpKeyNameForError`); the IAM client also strips the request URL (built from that name) out of a transport error (`redactGCPURLErr`). Why: keyorix issue #5919
  (an unreadable create reply orphaned a live, unrecorded credential upstream).
  Guard: `internal/rotation` `TestAzureUnreadableAddReply_*` (real Graph client against a stateful
  fake that adds the secret and then resets, truncates, answers 504 or omits secretText; concurrent
  rotation's key survives; caller cancelled; lookup fails; remove fails), `TestAzureAddRefused_NoLookupNoRemove`,
  `TestAzureAddPassword_PerAttemptDisplayName`, `TestAzureCommit_AddReplyLost_RemovesOnlyNewSecret`,
  `TestGCPSAUnreadableCreateReply_*` (one new key named, concurrent candidates named, list fails,
  caller cancelled, reply named the key, real IAM client 400 vs 502) and `TestGCPSACreateRefused_NoSecondList`, `TestGCPSAErrorsNeverEchoReplyKeyNames`, `TestGCPSAErrorsNeverEchoReplyKeyNames_RealClientTransport` (real IAM client, DELETE connection dropped: prior delete, rollback, eviction), `TestRedactGCPURLErr` and `TestGCPSAErrorsNameWellFormedKeys` (reply key names never reach the error text);
  oracle plant `rot-azure-empty-secret-ok`. **Not covered**: Graph or IAM listing lag (a just-created
  credential missing from the immediate listing is reported as "not listed / no new key", not
  retried); a process crash between the create and the cleanup leaves the Azure secret for an
  operator (its displayName still marks it as keyorix's).
