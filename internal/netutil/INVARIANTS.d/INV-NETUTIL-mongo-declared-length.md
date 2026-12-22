- **INV-NETUTIL-mongo-declared-length** A MongoDB client built for an operator-supplied endpoint
  (`internal/dynamic` `connectMongoTracked`, every dialer branch) dials through
  `MongoGuardDialer` (`MongoGuardDialerTLS` when TLS is configured), which fails the connection,
  before the driver sees the four length bytes, when a server message announces a length below 16
  (the header) or above `DefaultMongoMaxMessageBytes` (16 MiB + 16 KiB). An OP_COMPRESSED message
  must also announce at least 25 bytes and carry an uncompressedSize in [0, that same limit]; the
  chunk that completes the uncompressedSize field is withheld, before the driver holds the whole
  message. The guard decompresses nothing. Why:
  the Go driver allocates the whole announced length before reading a body byte, bounded only by
  the `maxMessageSizeBytes` the server itself declared in hello, and it decompresses every
  OP_COMPRESSED reply (negotiated or not) into a buffer of the server-supplied uncompressedSize
  (up to 2 GiB, from a 37-byte message); the read timeout only fires after the allocation has
  succeeded. With TLS the driver adds the session above its dialer, where
  a guard would see ciphertext, so the guard dialer terminates TLS with the caller's config,
  `opts.TLSConfig` is cleared, and the driver's revocation check is run on the negotiated state
  (`mongoRevocationCheck`). Guard: `internal/netutil` `TestMongoScanner*` (boundaries 15/16/limit/
  limit+1/negative, 1 to 3 byte fragments, byte-at-a-time), `TestMongoScannerBoundsCompressedUncompressedSize`, `TestMongoGuardConn*` (violating chunk
  withheld and cleared, connection closed, error sticky); end to end `internal/dynamic`
  `TestConnectMongoBoundsAnnouncedMessageLength` (plain, tracked, TLS, TLS tracked; red without the
  guard) and `TestConnectMongoBoundsCompressedUncompressedSize` (snappy, zlib, zstd; plain and TLS;
  red before the uncompressedSize check, with `TestMongoDriverWithoutWireGuardAllocatesAnnouncedLength` as the unguarded control). **Not covered**: a
  legitimate reply above the limit is refused (none exists for hello/ping/auth/createUser/dropUser);
  the guard bounds announced size, not actual traffic or time; the `allowPrivateNetwork=false`
  branch is not exercised end to end (a loopback target is refused first); the revocation check is
  unit-tested as a callback, not against a live OCSP responder; it does not apply to other MongoDB
  clients added later unless they dial through `MongoGuardDialer`.
