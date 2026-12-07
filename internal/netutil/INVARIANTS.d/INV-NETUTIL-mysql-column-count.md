- **INV-NETUTIL-mysql-column-count** A MySQL connection built for an operator-supplied endpoint
  (`internal/dynamic` `openMySQLConfig`, `internal/rotation` `MySQLExecutor.conn`) dials through
  `MySQLGuardDialerTLS` (`MySQLGuardDialer` with TLS termination), which refuses, before the driver reads it, every packet the driver reads as
  a response head that would make it size a column slice above `DefaultMySQLMaxColumns` (65536)
  or panic: the first packet of each command's response, and the packet after an OK whose status
  has SERVER_MORE_RESULTS_EXISTS or after a LOCAL INFILE request (the driver reads that one as
  the next result set header inside Query itself, and a hostile server sets the bit on its own,
  with no multi-statement setting). Refused shapes: an announced count above the bound; a
  truncated length-encoded count (including a short `0xfe`, which the driver never reads as
  EOF); an OK packet too short for its two lengths and status (the driver panics, or reads the
  status from the bytes after the packet); a short ERR or prepare response; a column count
  without its metadata byte when MariaDB cache metadata is negotiated. It also refuses a client
  that negotiates the compressed protocol (its framing is not tracked), so a `compress=true` DSN
  fails to connect. Packets of 0xffffff bytes and their continuations are one logical packet,
  and only the first client packet with sequence 1 is read as capability flags.
  The same holds on a TLS connection (`tls=true`, `tls=skip-verify`, and `tls=preferred` when
  the server offers TLS): the driver layers TLS over the connection it dials, with no hook to
  wrap the TLS connection, so the caller hands the driver `MySQLGuardDialerTLS`'s config, which
  trusts only a key generated in the process; the guard's connection ends the driver's TLS
  session in memory, opens its own to the server with the operator's config (verification,
  server name, client certificates), and scans the plaintext between, after the SSLRequest
  reading the handshake response at sequence 2. Server bytes are pulled only inside the
  driver's own read once every byte it wrote has been scanned and forwarded, so arming keeps
  wire order and unsolicited bytes stay on the socket for the driver's liveness check. A
  connection from `MySQLGuardDialer` (no TLS config for the server side) refuses an
  SSLRequest instead of passing ciphertext through, and an SSLRequest inside TLS is refused.
  Why: go-sql-driver/mysql (v1.10.1, v1.10.2 and the pinned v1.11.0 alike; v1.10.2 only fixed the truncated ERR
  packet, go-sql-driver/mysql#1858, and v1.11.0 turns four other malformed replies into errors, both of which the guard still refuses) sizes its column slice from the announced count before it
  reads a column packet, so a hostile or intercepted server could make the client allocate hundreds
  of megabytes (or panic) with a reply of a few bytes (fuzz-found, KFZ-2026-005; the MORE_RESULTS
  path and the short heads found in review of #4567); the driver's own fix was proposed upstream
  (go-sql-driver/mysql#1866) but closed unmerged, so the pinned v1.11.0 still needs this guard. Guard: `internal/netutil` `TestMySQLGuardAgreesWithDriver` (the pinned driver itself behind
  the guard: no panic and no large allocation for any reply the guard passes; the named harmful
  replies are first shown to misbehave unguarded), `TestMySQLScannerVerdicts` and
  `TestMySQLScannerContinuationPackets` (accept/reject vectors, every chunking),
  `TestMySQLScannerMatchesReference` (20k random dialogues against a reference built from the
  driver's own decoding, not from the scanner's rules), `FuzzMySQLScannerChunking` (verdict
  independent of how the stream is split), `TestMySQLGuardConn*` (violating chunk withheld,
  connection closed, sticky error, compression refused); over TLS `TestMySQLGuardTLSAgreesWithDriver`
  (the harmful replies served inside TLS first misbehave in the unguarded pinned driver, then are
  refused; random heads inside TLS leave the driver unharmed), `TestMySQLGuardTLSEarlyHeaderIsArmed`
  (wire order), `TestMySQLGuardTLSVerifiesServerWithUpstreamConfig`,
  `TestMySQLGuardTLSDriverConfigAloneFails`, `TestMySQLGuardTLSPreferred`,
  `TestMySQLGuardTLSBenignQuery`, `TestMySQLGuardDialerRefusesTLSItCannotTerminate`,
  `TestMySQLScannerResumedAfterTLS`; end to end
  `internal/dynamic` `TestOpenMySQLRejectsHostileColumnCount` (text, interpolated and prepared
  revoke queries; red without the guard: a large allocation or a panic) and `internal/rotation`
  `TestMySQLRotateRejectsHostileColumnCount` (rotation runs ExecContext, which skips columns
  without allocating, so red there is a stall; both assert the guard's reason on the driver log),
  and the same two over TLS against a self-signed server with `tls=skip-verify`,
  `TestOpenMySQLRejectsHostileColumnCountOverTLS` and `TestMySQLRotateRejectsHostileColumnCountOverTLS`
  (red before the termination, when the guard stepped aside after the SSLRequest).
  **Not covered**: result sets after a non-empty result set (read only by an explicit `rows.NextResultSet`, which
  no caller in the repository makes, and otherwise skipped without allocation); other announced
  sizes (row and packet lengths) and malformed column definitions; the guard bounds what the
  driver allocates from a head, not traffic or time. Wire-order dependency: a head the server
  sends before the client's command is not inspected, which is safe only because the driver
  refuses a new command while it holds unread bytes (`ErrBusyBuffer`). A caller that hands the
  driver its own `mysql.Config.TLS` with `MySQLGuardDialer` fails to connect (refused SSLRequest)
  rather than connecting unguarded; the guard cannot cover a driver that dials without its
  `DialFunc`.
