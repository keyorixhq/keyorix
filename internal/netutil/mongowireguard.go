package netutil

// mongowireguard.go — bounds what a MongoDB server may make a client allocate.
//
// Every MongoDB wire message starts with an int32 messageLength that counts the whole
// message, header included. The Go driver reads those four bytes, checks them against
// the maxMessageSizeBytes the SERVER declared in its hello reply (48,000,000 before
// any hello), and allocates the whole declared size before reading a single body byte.
// A server that declares a large limit and then announces a large message therefore
// makes the client reserve that much memory for a four-byte reply, and the read
// timeout does not help because it only fires after the allocation has succeeded.
// MongoGuardDialer wraps the connection a client dials and checks the announced
// length in the byte stream, failing the connection with an error before the client
// sees the four length bytes of an oversized or malformed message.
//
// The guard is a flat scanner like respguard.go: it only needs (1) each message's
// announced length and (2) where each message ends so the next header is found. It
// does not look at the opcode, so OP_COMPRESSED is checked the same way as any other
// message (the announced length covers the compressed bytes; the guard decompresses
// nothing).

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
)

const (
	// DefaultMongoMaxMessageBytes bounds the messageLength a server may announce. A
	// single BSON document is at most 16 MiB and the server adds 16 KiB of command
	// overhead on top (its own BSONObjMaxInternalSize), so a reply carrying one document
	// never exceeds 16 MiB + 16 KiB. Every reply keyorix reads from MongoDB (hello, ping,
	// authentication, createUser, dropUser) is a few hundred bytes; the limit is chosen
	// above the largest single-document reply rather than near what is read today, and
	// well below the 48,000,000 the driver would accept before any hello.
	DefaultMongoMaxMessageBytes int32 = 16<<20 + 16<<10

	// mongoMinMessageBytes is the smallest valid message: the 16-byte header
	// (messageLength, requestID, responseTo, opCode) with no body.
	mongoMinMessageBytes int32 = 16

	mongoLengthBytes = 4
)

// MongoLimits configures MongoGuardDialer. Zero values select the defaults.
type MongoLimits struct {
	MaxMessageBytes int32
}

func (l MongoLimits) withDefaults() MongoLimits {
	if l.MaxMessageBytes <= 0 {
		l.MaxMessageBytes = DefaultMongoMaxMessageBytes
	}
	return l
}

// ErrMongoLimit is matched (errors.Is) by every error the guard returns.
var ErrMongoLimit = errors.New("netutil: MongoDB wire message rejected")

type mongoLimitError struct{ reason string }

func (e *mongoLimitError) Error() string {
	return "netutil: MongoDB wire message rejected: " + e.reason
}
func (e *mongoLimitError) Is(t error) bool { return t == ErrMongoLimit }

// mongoScanner is the streaming state machine. It is not safe for concurrent use.
type mongoScanner struct {
	lim  MongoLimits
	hdr  [mongoLengthBytes]byte
	hn   int   // length bytes collected so far
	skip int64 // bytes of the current message still to come
}

func newMongoScanner(l MongoLimits) *mongoScanner { return &mongoScanner{lim: l.withDefaults()} }

// feed scans p, which holds the next bytes of the server stream, and returns an error
// at the first announced length outside [16, MaxMessageBytes]. After an error the
// scanner must not be reused.
func (s *mongoScanner) feed(p []byte) error {
	for len(p) > 0 {
		if s.skip > 0 {
			n := min(s.skip, int64(len(p)))
			s.skip -= n
			p = p[n:]
			continue
		}
		s.hdr[s.hn] = p[0]
		s.hn++
		p = p[1:]
		if s.hn < mongoLengthBytes {
			continue
		}
		s.hn = 0
		n := int32(binary.LittleEndian.Uint32(s.hdr[:])) // #nosec G115 -- messageLength is an int32 on the wire; a value with the high bit set reads as negative and is rejected by the n < mongoMinMessageBytes check below
		if n < mongoMinMessageBytes {
			return &mongoLimitError{fmt.Sprintf("announced message length %d is below the %d-byte header", n, mongoMinMessageBytes)}
		}
		if n > s.lim.MaxMessageBytes {
			return &mongoLimitError{fmt.Sprintf("announced message length %d exceeds the %d-byte limit", n, s.lim.MaxMessageBytes)}
		}
		s.skip = int64(n) - mongoLengthBytes
	}
	return nil
}

// mongoGuardConn applies a mongoScanner to everything read from the server. After a
// violation it is closed and every later Read returns the same error.
//
// It deliberately does not expose syscall.Conn, so nothing can read the socket
// beneath the scanner.
type mongoGuardConn struct {
	net.Conn
	mu  sync.Mutex
	sc  *mongoScanner
	err error
}

func (c *mongoGuardConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	if c.err != nil {
		err := c.err
		c.mu.Unlock()
		return 0, err
	}
	c.mu.Unlock()

	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		verr := c.sc.feed(p[:n])
		if verr != nil {
			c.err = verr
		}
		c.mu.Unlock()
		if verr != nil {
			// Withhold the whole chunk: the client allocates only once it holds all four
			// length bytes, and the chunk that completes them is the one withheld. The
			// bytes already sit in the caller's buffer, so clear them too.
			clear(p[:n])
			_ = c.Conn.Close()
			return 0, verr
		}
	}
	return n, err
}

// MongoGuardDialer wraps next so every connection it returns enforces lim on the
// MongoDB wire stream read from the server. Wrap the OUTERMOST dialer, after any TLS
// layer, so the guard sees plaintext wire messages; MongoGuardDialerTLS terminates
// TLS for a client that would otherwise add it above the dialer.
func MongoGuardDialer(next func(ctx context.Context, network, addr string) (net.Conn, error), lim MongoLimits) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := next(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return &mongoGuardConn{Conn: conn, sc: newMongoScanner(lim)}, nil
	}
}

// MongoGuardDialerTLS is MongoGuardDialer for a connection that uses TLS. The MongoDB
// driver starts TLS itself on the connection its dialer returns, so a guard inside
// the dialer would see TLS records instead of wire messages. This dialer therefore
// performs the client handshake with cfg (ServerName defaults to the host of addr) and
// guards the plaintext inside the session; the caller must clear the TLS config it
// gave the driver so the driver does not start a second session.
//
// verify, if non-nil, runs after a successful handshake with the negotiated state and
// can refuse the connection (the driver's certificate revocation check, which
// otherwise runs in the driver's own TLS step).
func MongoGuardDialerTLS(next func(ctx context.Context, network, addr string) (net.Conn, error), cfg *tls.Config, lim MongoLimits, verify func(ctx context.Context, cs tls.ConnectionState) error) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := next(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		c := cfg.Clone()
		if c.ServerName == "" {
			if host, _, err := net.SplitHostPort(addr); err == nil {
				c.ServerName = host
			} else {
				c.ServerName = addr
			}
		}
		tc := tls.Client(conn, c)
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		if verify != nil {
			if err := verify(ctx, tc.ConnectionState()); err != nil {
				_ = tc.Close()
				return nil, err
			}
		}
		return &mongoGuardConn{Conn: tc, sc: newMongoScanner(lim)}, nil
	}
}
