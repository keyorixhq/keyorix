package dynamic

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

const (
	wgOpReply = 1
	wgOpQuery = 2004
	wgOpMsg   = 2013

	// What the scripted server declares as its message size limit in hello, and the
	// length it announces for the reply to ping when it is hostile.
	wgDeclaredLimit   = int32(1_000_000_000)
	wgHostileAnnounce = 900_000_000
)

// wgServer is a scripted MongoDB server: it answers the driver's handshake and
// monitoring (hello, in OP_QUERY or OP_MSG form) and every other command with ok:1,
// except that with hostilePing it answers ping with only a four-byte length that
// announces wgHostileAnnounce bytes.
type wgServer struct {
	tls         *tls.Config
	hostilePing bool
	// hostileCompressed, when non-zero, answers ping with a tiny OP_COMPRESSED message
	// using this compressor ID whose uncompressedSize field claims wgHostileAnnounce.
	hostileCompressed byte
	chunk             int // write replies in pieces of this many bytes (0: whole)
}

const wgOpCompressed = 2012

// wgHostileCompressedReply is an OP_COMPRESSED message a few dozen bytes long whose
// uncompressedSize field claims wgHostileAnnounce bytes; the driver sizes its
// decompression buffer from that field.
func wgHostileCompressedReply(respTo int32, compressor byte) []byte {
	var payload []byte
	switch compressor {
	case 1: // snappy: the payload starts with the varint decoded length
		payload = binary.AppendUvarint(nil, wgHostileAnnounce)
		payload = append(payload, 0, 0)
	case 2: // zlib: a valid header, then a truncated stream
		payload = []byte{0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01}
	default: // zstd (3): never decoded before the buffer is allocated
		payload = []byte{0x28, 0xb5, 0x2f, 0xfd, 0, 0, 0, 0}
	}
	b := wgHeader(16+4+4+1+len(payload), respTo, wgOpCompressed)
	b = binary.LittleEndian.AppendUint32(b, wgOpMsg)
	b = binary.LittleEndian.AppendUint32(b, wgHostileAnnounce)
	b = append(b, compressor)
	return append(b, payload...)
}

func wgBSON(t *testing.T, d bson.D) []byte {
	t.Helper()
	b, err := bson.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func wgHeader(total int, respTo int32, op uint32) []byte {
	h := make([]byte, 16)
	binary.LittleEndian.PutUint32(h[0:], uint32(total))
	binary.LittleEndian.PutUint32(h[4:], 7)
	binary.LittleEndian.PutUint32(h[8:], uint32(respTo))
	binary.LittleEndian.PutUint32(h[12:], op)
	return h
}

func wgOpMsgReply(respTo int32, doc []byte) []byte {
	b := wgHeader(16+4+1+len(doc), respTo, wgOpMsg)
	b = append(b, 0, 0, 0, 0, 0) // flagBits, section kind 0
	return append(b, doc...)
}

func wgOpReplyMsg(respTo int32, doc []byte) []byte {
	b := wgHeader(16+20+len(doc), respTo, wgOpReply)
	b = append(b, make([]byte, 4+8+4)...) // responseFlags, cursorID, startingFrom
	b = binary.LittleEndian.AppendUint32(b, 1)
	return append(b, doc...)
}

func (s *wgServer) start(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no loopback listener (environment): %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(t, c)
		}
	}()
	return ln.Addr().String()
}

func (s *wgServer) write(c net.Conn, b []byte) {
	if s.chunk <= 0 {
		_, _ = c.Write(b)
		return
	}
	for len(b) > 0 {
		n := min(s.chunk, len(b))
		if _, err := c.Write(b[:n]); err != nil {
			return
		}
		b = b[n:]
		time.Sleep(time.Millisecond)
	}
}

func (s *wgServer) serve(t *testing.T, raw net.Conn) {
	defer func() { _ = raw.Close() }()
	c := raw
	if s.tls != nil {
		tc := tls.Server(raw, s.tls)
		if tc.Handshake() != nil {
			return
		}
		c = tc
	}
	hello := wgBSON(t, bson.D{
		{Key: "helloOk", Value: true}, {Key: "isWritablePrimary", Value: true}, {Key: "ismaster", Value: true},
		{Key: "maxBsonObjectSize", Value: int32(16777216)}, {Key: "maxMessageSizeBytes", Value: wgDeclaredLimit},
		{Key: "maxWriteBatchSize", Value: int32(100000)}, {Key: "minWireVersion", Value: int32(0)},
		{Key: "maxWireVersion", Value: int32(21)}, {Key: "readOnly", Value: false}, {Key: "ok", Value: 1.0},
	})
	ok := wgBSON(t, bson.D{{Key: "ok", Value: 1.0}})
	for {
		var h [16]byte
		if _, err := io.ReadFull(c, h[:]); err != nil {
			return
		}
		total := int(binary.LittleEndian.Uint32(h[0:]))
		reqID := int32(binary.LittleEndian.Uint32(h[4:]))
		op := binary.LittleEndian.Uint32(h[12:])
		body := make([]byte, total-16)
		if _, err := io.ReadFull(c, body); err != nil {
			return
		}
		var doc []byte
		switch op {
		case wgOpMsg: // flagBits(4), kind(1), document
			doc = body[5:]
		case wgOpQuery: // flags(4), collection cstring, skip(4), return(4), document
			i := 4
			for body[i] != 0 {
				i++
			}
			doc = body[i+1+8:]
		default:
			return
		}
		cmd := ""
		if els, err := bson.Raw(doc).Elements(); err == nil && len(els) > 0 {
			cmd = strings.ToLower(els[0].Key())
		}
		reply := ok
		switch cmd {
		case "hello", "ismaster":
			reply = hello
		case "ping":
			if s.hostileCompressed != 0 {
				s.write(c, wgHostileCompressedReply(reqID, s.hostileCompressed))
				_, _ = io.Copy(io.Discard, c)
				return
			}
			if s.hostilePing {
				var l [4]byte
				binary.LittleEndian.PutUint32(l[:], wgHostileAnnounce)
				_, _ = c.Write(l[:])
				_, _ = io.Copy(io.Discard, c) // hold the connection until the client closes it
				return
			}
		}
		if op == wgOpQuery {
			s.write(c, wgOpReplyMsg(reqID, reply))
		} else {
			s.write(c, wgOpMsgReply(reqID, reply))
		}
	}
}

// wgTLSConfig is a self-signed server identity for "127.0.0.1".
func wgTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
}

// wgAllocated runs fn and returns how many bytes the process allocated meanwhile.
func wgAllocated(fn func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

const wgQuick = "serverSelectionTimeoutMS=3000&directConnection=true"

// A server that declares a large message size limit in hello and then announces a
// large message must not make connectMongo allocate what is announced: the wire
// guard fails the connection before the driver has the four length bytes.
func TestConnectMongoBoundsAnnouncedMessageLength(t *testing.T) {
	for _, tc := range []struct {
		name    string
		tls     bool
		tracked bool
	}{
		{"plain", false, false},
		{"plain tracked", false, true},
		{"tls", true, false},
		{"tls tracked", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := &wgServer{hostilePing: true}
			uri := "mongodb://%s/?" + wgQuick
			if tc.tls {
				srv.tls = wgTLSConfig(t)
				uri += "&tls=true&tlsInsecure=true"
			}
			addr := srv.start(t)
			var tracker *ConnTracker
			if tc.tracked {
				tracker = &ConnTracker{}
			}
			var client *mongo.Client
			var err error
			start := time.Now()
			grew := wgAllocated(func() {
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				client, err = connectMongoTracked(ctx, strings.Replace(uri, "%s", addr, 1), true, true, tracker)
			})
			if client != nil {
				_ = client.Disconnect(context.Background())
				t.Fatal("connectMongo succeeded against a server whose reply announces an oversized message")
			}
			t.Logf("allocated %d KiB while handling an announced %d MiB message", grew>>10, wgHostileAnnounce>>20)
			if grew > 64<<20 {
				t.Errorf("allocated %d MiB; the guard should stop it near zero", grew>>20)
			}
			if err == nil || !strings.Contains(err.Error(), "MongoDB wire message rejected") {
				t.Fatalf("error = %v, want the wire guard's rejection", err)
			}
			if elapsed := time.Since(start); elapsed > 15*time.Second {
				t.Fatalf("took %s", elapsed)
			}
		})
	}
}

// An OP_COMPRESSED reply with a tiny messageLength but a huge uncompressedSize must
// not make the driver allocate that size: the driver decompresses any OP_COMPRESSED
// reply whether or not compression was negotiated, and sizes its buffer from the
// server-supplied field.
func TestConnectMongoBoundsCompressedUncompressedSize(t *testing.T) {
	for _, comp := range []struct {
		name string
		id   byte
	}{{"snappy", 1}, {"zlib", 2}, {"zstd", 3}} {
		for _, tc := range []struct {
			name string
			tls  bool
		}{{"plain", false}, {"tls", true}} {
			t.Run(comp.name+" "+tc.name, func(t *testing.T) {
				srv := &wgServer{hostileCompressed: comp.id}
				uri := "mongodb://%s/?" + wgQuick
				if tc.tls {
					srv.tls = wgTLSConfig(t)
					uri += "&tls=true&tlsInsecure=true"
				}
				addr := srv.start(t)
				var client *mongo.Client
				var err error
				grew := wgAllocated(func() {
					ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
					defer cancel()
					client, err = connectMongoTracked(ctx, strings.Replace(uri, "%s", addr, 1), true, true, nil)
				})
				if client != nil {
					_ = client.Disconnect(context.Background())
					t.Fatal("connectMongo succeeded against a server whose reply claims an oversized uncompressedSize")
				}
				t.Logf("allocated %d KiB while handling a claimed %d MiB uncompressedSize", grew>>10, wgHostileAnnounce>>20)
				if grew > 64<<20 {
					t.Errorf("allocated %d MiB; the guard should stop it near zero", grew>>20)
				}
				if err == nil || !strings.Contains(err.Error(), "MongoDB wire message rejected") {
					t.Fatalf("error = %v, want the wire guard's rejection", err)
				}
			})
		}
	}
}

// Control for the test above: the same server and the same driver with no guard in
// front of the connection. The driver trusts the limit the server declared in hello
// and allocates the announced size, which is what the wire guard prevents. If the
// driver ever starts bounding this itself, this control fails and the guard's
// premise needs a second look.
func TestMongoDriverWithoutWireGuardAllocatesAnnouncedLength(t *testing.T) {
	addr := (&wgServer{hostilePing: true}).start(t)
	var pingErr error
	grew := wgAllocated(func() {
		client, err := mongo.Connect(options.Client().ApplyURI("mongodb://" + addr + "/?" + wgQuick))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = client.Disconnect(context.Background()) }()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		pingErr = client.Ping(ctx, nil)
	})
	if pingErr == nil {
		t.Fatal("ping against the scripted server succeeded")
	}
	t.Logf("the unguarded driver allocated %d MiB for an announced %d MiB message", grew>>20, wgHostileAnnounce>>20)
	if grew < wgHostileAnnounce/2 {
		t.Fatalf("the unguarded driver allocated only %d MiB for an announced %d MiB message: the control no longer shows the exposure", grew>>20, wgHostileAnnounce>>20)
	}
}

// Replies that are fine flow through the guard unchanged, over plain TCP and TLS,
// whole or arriving one to three bytes at a time.
func TestConnectMongoWireGuardPassesNormalReplies(t *testing.T) {
	for _, tc := range []struct {
		name  string
		tls   bool
		chunk int
	}{
		{"plain", false, 0},
		{"plain one byte at a time", false, 1},
		{"plain two bytes at a time", false, 2},
		{"plain three bytes at a time", false, 3},
		{"tls", true, 0},
		{"tls one byte at a time", true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := &wgServer{chunk: tc.chunk}
			uri := "mongodb://%s/?" + wgQuick
			if tc.tls {
				srv.tls = wgTLSConfig(t)
				uri += "&tls=true&tlsInsecure=true"
			}
			addr := srv.start(t)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			client, err := connectMongo(ctx, strings.Replace(uri, "%s", addr, 1), true, true)
			if err != nil {
				t.Fatalf("connectMongo: %v", err)
			}
			defer func() { _ = client.Disconnect(context.Background()) }()
			if err := client.Ping(ctx, nil); err != nil {
				t.Fatalf("second ping: %v", err)
			}
		})
	}
}

// The guard terminates TLS in place of the driver, so it must keep what the driver's
// own TLS step does: an untrusted certificate is refused unless the operator opted
// into tlsInsecure.
func TestConnectMongoWireGuardKeepsCertificateVerification(t *testing.T) {
	addr := (&wgServer{tls: wgTLSConfig(t)}).start(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	client, err := connectMongo(ctx, "mongodb://"+addr+"/?serverSelectionTimeoutMS=1500&directConnection=true&tls=true", true, false)
	if client != nil {
		_ = client.Disconnect(context.Background())
		t.Fatal("connected to a server presenting an untrusted certificate")
	}
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("error = %v, want a certificate verification failure", err)
	}
}
