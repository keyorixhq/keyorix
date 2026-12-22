package netutil

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

const mongoOpMsg = 2013

// mongoMsg returns a wire message whose announced length is announced and whose real
// size is realBody bytes after the 16-byte header (announced and real size differ when
// a test announces more than it sends).
func mongoMsg(announced int32, opcode uint32, realBody int) []byte {
	b := make([]byte, 16+realBody)
	binary.LittleEndian.PutUint32(b[0:], uint32(announced))
	binary.LittleEndian.PutUint32(b[4:], 1)
	binary.LittleEndian.PutUint32(b[8:], 0)
	binary.LittleEndian.PutUint32(b[12:], opcode)
	return b
}

func feedMongoChunks(l MongoLimits, stream []byte, chunk int) error {
	s := newMongoScanner(l)
	for len(stream) > 0 {
		n := min(chunk, len(stream))
		if err := s.feed(stream[:n]); err != nil {
			return err
		}
		stream = stream[n:]
	}
	return nil
}

func TestMongoScannerBoundaryLengths(t *testing.T) {
	const limit = 4096
	l := MongoLimits{MaxMessageBytes: limit}
	for _, tc := range []struct {
		name      string
		announced int32
		bad       bool
	}{
		{"zero", 0, true},
		{"one below header", 15, true},
		{"exactly the header", 16, false},
		{"at the limit", limit, false},
		{"one over the limit", limit + 1, true},
		{"negative one", -1, true},
		{"most negative int32", -1 << 31, true},
		{"max int32", 1<<31 - 1, true},
	} {
		// A conforming sender sends exactly what it announces; for a bad length only the
		// four length bytes matter.
		body := 0
		if !tc.bad {
			body = int(tc.announced) - 16
		}
		err := feedMongoChunks(l, mongoMsg(tc.announced, mongoOpMsg, body), 1<<20)
		if tc.bad && !errors.Is(err, ErrMongoLimit) {
			t.Errorf("%s (%d): err = %v, want ErrMongoLimit", tc.name, tc.announced, err)
		}
		if !tc.bad && err != nil {
			t.Errorf("%s (%d): err = %v, want nil", tc.name, tc.announced, err)
		}
	}
}

func TestMongoScannerZeroValueSelectsDefaults(t *testing.T) {
	l := MongoLimits{}
	if err := newMongoScanner(l).feed(mongoMsg(DefaultMongoMaxMessageBytes, mongoOpMsg, 0)[:4]); err != nil {
		t.Fatalf("announced length at the default limit: %v", err)
	}
	if err := newMongoScanner(l).feed(mongoMsg(DefaultMongoMaxMessageBytes+1, mongoOpMsg, 0)[:4]); !errors.Is(err, ErrMongoLimit) {
		t.Fatalf("announced length one over the default limit: err = %v, want ErrMongoLimit", err)
	}
	if err := newMongoScanner(MongoLimits{MaxMessageBytes: -5}).feed(mongoMsg(1000, mongoOpMsg, 0)[:4]); err != nil {
		t.Fatalf("a negative limit must select the default: %v", err)
	}
}

// The 48,000,000 bytes the driver accepts before any hello is above the default limit,
// and 16 MiB + 16 KiB (one maximal document plus command overhead) is within it.
func TestMongoDefaultLimitCoversOneDocument(t *testing.T) {
	if DefaultMongoMaxMessageBytes < 16<<20+16<<10 {
		t.Fatalf("default limit %d is below one maximal BSON document plus overhead", DefaultMongoMaxMessageBytes)
	}
	if DefaultMongoMaxMessageBytes >= 48_000_000 {
		t.Fatalf("default limit %d is not below the driver's pre-hello bound", DefaultMongoMaxMessageBytes)
	}
}

func TestMongoScannerFragmentedAndBackToBack(t *testing.T) {
	l := MongoLimits{MaxMessageBytes: 1 << 20}
	// A body that looks like a huge length header must be skipped, not scanned.
	body := mongoMsg(100, mongoOpMsg, 84)
	for i := 16; i < len(body); i += 4 {
		binary.LittleEndian.PutUint32(body[i:], 0x7fffffff)
	}
	var stream []byte
	stream = append(stream, body...)
	stream = append(stream, mongoMsg(16, mongoOpMsg, 0)...)
	stream = append(stream, mongoMsg(200, mongoOpCompressed, 184)...)
	for _, chunk := range []int{1, 2, 3, 5, 16, 17, 1 << 20} {
		if err := feedMongoChunks(l, stream, chunk); err != nil {
			t.Fatalf("chunk size %d: %v", chunk, err)
		}
	}
	// Every split of the length field of a bad second message is caught.
	bad := append(mongoMsg(16, mongoOpMsg, 0), mongoMsg(1<<30, mongoOpMsg, 0)...)
	for _, chunk := range []int{1, 2, 3, 4, 7} {
		if err := feedMongoChunks(l, bad, chunk); !errors.Is(err, ErrMongoLimit) {
			t.Fatalf("chunk size %d: err = %v, want ErrMongoLimit", chunk, err)
		}
	}
}

func TestMongoScannerChecksCompressedLengthLikeAnyOther(t *testing.T) {
	l := MongoLimits{MaxMessageBytes: 4096}
	if err := feedMongoChunks(l, mongoMsg(1<<29, mongoOpCompressed, 0), 1); !errors.Is(err, ErrMongoLimit) {
		t.Fatalf("oversized OP_COMPRESSED: err = %v, want ErrMongoLimit", err)
	}
	if err := feedMongoChunks(l, mongoMsg(64, mongoOpCompressed, 48), 1); err != nil {
		t.Fatalf("small OP_COMPRESSED: %v", err)
	}
}

// mongoCompressedMsg returns a well-formed OP_COMPRESSED message announcing total bytes
// (total >= 25) whose uncompressedSize field is uncompressed.
func mongoCompressedMsg(total int32, uncompressed int32) []byte {
	b := mongoMsg(total, mongoOpCompressed, int(total)-16)
	binary.LittleEndian.PutUint32(b[16:], mongoOpMsg)
	binary.LittleEndian.PutUint32(b[20:], uint32(uncompressed))
	b[24] = 2 // zlib
	return b
}

// The driver sizes its decompression buffer from the uncompressedSize field, so it is
// bounded by the same limit as messageLength, however the bytes arrive.
func TestMongoScannerBoundsCompressedUncompressedSize(t *testing.T) {
	const limit = 4096
	l := MongoLimits{MaxMessageBytes: limit}
	for _, tc := range []struct {
		name         string
		uncompressed int32
		bad          bool
	}{
		{"zero", 0, false},
		{"at the limit", limit, false},
		{"one over the limit", limit + 1, true},
		{"negative one", -1, true},
		{"most negative int32", -1 << 31, true},
		{"max int32", 1<<31 - 1, true},
	} {
		// Every fragmentation, which includes splits inside each of bytes 16..23.
		for _, chunk := range []int{1, 2, 3, 5, 8, 24, 1 << 20} {
			err := feedMongoChunks(l, mongoCompressedMsg(64, tc.uncompressed), chunk)
			if tc.bad && !errors.Is(err, ErrMongoLimit) {
				t.Errorf("%s, chunk %d: err = %v, want ErrMongoLimit", tc.name, chunk, err)
			}
			if !tc.bad && err != nil {
				t.Errorf("%s, chunk %d: err = %v, want nil", tc.name, chunk, err)
			}
		}
	}
	// A guarded message is followed by more messages: the header prefix must not eat
	// bytes of the next message.
	stream := append(mongoCompressedMsg(30, 100), mongoMsg(16, mongoOpMsg, 0)...)
	stream = append(stream, mongoCompressedMsg(25, 1)...)
	stream = append(stream, mongoMsg(1<<30, mongoOpMsg, 0)...)
	for _, chunk := range []int{1, 2, 3, 7, 1 << 20} {
		if err := feedMongoChunks(l, stream, chunk); !errors.Is(err, ErrMongoLimit) {
			t.Errorf("back to back, chunk %d: err = %v, want the oversized last message rejected", chunk, err)
		}
		if err := feedMongoChunks(l, stream[:len(stream)-16], chunk); err != nil {
			t.Errorf("back to back, chunk %d: valid messages rejected: %v", chunk, err)
		}
	}
	// An OP_COMPRESSED too short to carry originalOpcode, uncompressedSize and
	// compressorId is malformed.
	for _, total := range []int32{16, 20, 24} {
		if err := feedMongoChunks(l, mongoMsg(total, mongoOpCompressed, int(total)-16), 1); !errors.Is(err, ErrMongoLimit) {
			t.Errorf("OP_COMPRESSED of %d bytes: err = %v, want ErrMongoLimit", total, err)
		}
	}
}

// The chunk that completes uncompressedSize is the one withheld, so the driver never
// holds the whole message.
func TestMongoGuardConnFailsTheReadThatCompletesUncompressedSize(t *testing.T) {
	g, s := mongoGuardedPipe(t, MongoLimits{MaxMessageBytes: 4096})
	msg := mongoCompressedMsg(64, 1<<30)
	go func() { _, _ = s.Write(msg) }()
	buf := make([]byte, len(msg))
	got := 0
	for got < 24 {
		n, err := g.Read(buf[got:])
		got += n
		if err != nil {
			if !errors.Is(err, ErrMongoLimit) {
				t.Fatalf("err = %v, want ErrMongoLimit", err)
			}
			if got >= 24 {
				t.Fatalf("the read completing uncompressedSize delivered %d bytes", got)
			}
			return
		}
	}
	t.Fatal("no error before the driver held all of the uncompressedSize field")
}

// mongoGuardedPipe returns the client end of a guarded connection and the server end.
func mongoGuardedPipe(t *testing.T, l MongoLimits) (client, server net.Conn) {
	t.Helper()
	c, s := net.Pipe()
	t.Cleanup(func() { _ = c.Close(); _ = s.Close() })
	g, err := MongoGuardDialer(func(context.Context, string, string) (net.Conn, error) { return c, nil }, l)(context.Background(), "tcp", "x:1")
	if err != nil {
		t.Fatal(err)
	}
	return g, s
}

// A client that, like the driver, reads the four length bytes with io.ReadFull and
// allocates right after: the guard must fail the read that completes them, however
// the bytes arrive.
func TestMongoGuardConnFailsTheReadThatCompletesTheLength(t *testing.T) {
	for _, chunk := range []int{1, 2, 3, 4, 16} {
		client, server := mongoGuardedPipe(t, MongoLimits{MaxMessageBytes: 1 << 20})
		msg := mongoMsg(900_000_000, mongoOpMsg, 0)
		go func() {
			for b := msg; len(b) > 0; {
				n := min(chunk, len(b))
				if _, err := server.Write(b[:n]); err != nil {
					return
				}
				b = b[n:]
			}
		}()
		var size [4]byte
		n, err := io.ReadFull(client, size[:])
		if !errors.Is(err, ErrMongoLimit) {
			t.Fatalf("chunk %d: ReadFull err = %v (n=%d), want ErrMongoLimit", chunk, err, n)
		}
		if binary.LittleEndian.Uint32(size[:]) == 900_000_000 {
			t.Fatalf("chunk %d: the guard returned the oversized length to the client", chunk)
		}
		if _, err := client.Read(make([]byte, 8)); !errors.Is(err, ErrMongoLimit) {
			t.Fatalf("chunk %d: a later Read err = %v, want the same rejection", chunk, err)
		}
	}
}

func TestMongoGuardConnPassesNormalTraffic(t *testing.T) {
	client, server := mongoGuardedPipe(t, MongoLimits{})
	want := append(mongoMsg(64, mongoOpMsg, 48), mongoMsg(20, mongoOpMsg, 4)...)
	go func() { _, _ = server.Write(want) }()
	got := make([]byte, len(want))
	if _, err := io.ReadFull(client, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if string(got) != string(want) {
		t.Fatal("bytes changed on the way through the guard")
	}
}

func TestMongoGuardConnWritesAreUntouched(t *testing.T) {
	client, server := mongoGuardedPipe(t, MongoLimits{})
	go func() { _, _ = client.Write([]byte("anything the client sends")) }()
	got := make([]byte, len("anything the client sends"))
	if _, err := io.ReadFull(server, got); err != nil || string(got) != "anything the client sends" {
		t.Fatalf("server read %q, %v", got, err)
	}
}

func TestMongoGuardDialerPropagatesDialError(t *testing.T) {
	want := errors.New("boom")
	_, err := MongoGuardDialer(func(context.Context, string, string) (net.Conn, error) { return nil, want }, MongoLimits{})(context.Background(), "tcp", "x:1")
	if !errors.Is(err, want) {
		t.Fatalf("err = %v, want %v", err, want)
	}
}

// tlsMongoServer serves payload inside a TLS session on loopback and returns the dial
// function for it.
func tlsMongoServer(t *testing.T, payload []byte) func(ctx context.Context, network, addr string) (net.Conn, error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no loopback listener (environment): %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	cfg := myServerTLS(t)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				tc := tls.Server(c, cfg)
				if tc.Handshake() != nil {
					return
				}
				_, _ = tc.Write(payload)
				_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
				_, _ = io.Copy(io.Discard, tc)
			}()
		}
	}()
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
	}
}

func TestMongoGuardDialerTLSGuardsThePlaintext(t *testing.T) {
	skip := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}

	dial := MongoGuardDialerTLS(tlsMongoServer(t, mongoMsg(900_000_000, mongoOpMsg, 0)), skip, MongoLimits{}, nil)
	conn, err := dial(context.Background(), "tcp", "hostile.test:27017")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	var size [4]byte
	if _, err := io.ReadFull(conn, size[:]); !errors.Is(err, ErrMongoLimit) {
		t.Fatalf("oversized length inside TLS: err = %v, want ErrMongoLimit", err)
	}

	good := mongoMsg(64, mongoOpMsg, 48)
	dial = MongoGuardDialerTLS(tlsMongoServer(t, good), skip, MongoLimits{}, nil)
	conn2, err := dial(context.Background(), "tcp", "hostile.test:27017")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn2.Close() }()
	got := make([]byte, len(good))
	if _, err := io.ReadFull(conn2, got); err != nil || string(got) != string(good) {
		t.Fatalf("normal message inside TLS: %v", err)
	}
}

func TestMongoGuardDialerTLSVerifiesTheServer(t *testing.T) {
	// A self-signed certificate nobody trusts: without InsecureSkipVerify the handshake fails.
	dial := MongoGuardDialerTLS(tlsMongoServer(t, mongoMsg(16, mongoOpMsg, 0)), &tls.Config{MinVersion: tls.VersionTLS12}, MongoLimits{}, nil)
	if conn, err := dial(context.Background(), "tcp", "hostile.test:27017"); err == nil {
		_ = conn.Close()
		t.Fatal("handshake with an untrusted certificate succeeded")
	}
}

func TestMongoGuardDialerTLSServerNameDefaultsToTheHost(t *testing.T) {
	var gotName string
	cfg := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}
	dial := MongoGuardDialerTLS(tlsMongoServer(t, mongoMsg(16, mongoOpMsg, 0)), cfg, MongoLimits{}, func(_ context.Context, cs tls.ConnectionState) error {
		gotName = cs.ServerName
		return nil
	})
	conn, err := dial(context.Background(), "tcp", "db.example.test:27017")
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if gotName != "db.example.test" {
		t.Fatalf("ServerName = %q, want the host of the address", gotName)
	}
	if cfg.ServerName != "" {
		t.Fatal("the caller's tls.Config was modified")
	}
}

func TestMongoGuardDialerTLSVerifyRefusalClosesTheConnection(t *testing.T) {
	refuse := errors.New("revoked")
	dial := MongoGuardDialerTLS(tlsMongoServer(t, mongoMsg(16, mongoOpMsg, 0)), &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, MongoLimits{}, func(context.Context, tls.ConnectionState) error { return refuse })
	if conn, err := dial(context.Background(), "tcp", "hostile.test:27017"); !errors.Is(err, refuse) || conn != nil {
		t.Fatalf("conn=%v err=%v, want the verify error and no connection", conn, err)
	}
}
