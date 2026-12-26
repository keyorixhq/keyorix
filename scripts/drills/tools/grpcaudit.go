//go:build ignore

// grpcaudit is the gRPC half of the restart-chain drill's integrity-notice check (ADR-134 D7,
// AUDIT-NOTICE-GRPC-1): it reads the audit log over gRPC the way a client would and says whether the
// responses carry the audit integrity notice.
//
// Usage: go run grpcaudit.go <host:port> <ca-cert.pem> <header-file>
//
// <header-file> holds one "Authorization: Bearer <token>" line (0600, as the drills write them), so
// the token never travels on argv. It prints exactly two lines on stdout:
//
//	unary: <notice message | none>
//	stream: <notice message | none>
//
// "unary" is GetAuditLogs (the notice is a response field), "stream" is StreamAuditLogs (the notice is
// a serialized AuditIntegrityNotice in the response header keyorix-audit-integrity-notice-bin). A
// failed call exits 1 with the status on stderr.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"

	"github.com/keyorixhq/keyorix/server/proto/pb"
)

func die(format string, a ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", a...)
	os.Exit(1)
}

func main() {
	if len(os.Args) != 4 {
		die("usage: go run grpcaudit.go <host:port> <ca-cert.pem> <header-file>")
	}
	addr, caFile, hdrFile := os.Args[1], os.Args[2], os.Args[3]
	pem, err := os.ReadFile(caFile)
	if err != nil {
		die("read CA: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		die("CA file holds no certificate")
	}
	raw, err := os.ReadFile(hdrFile)
	if err != nil {
		die("read header file: %v", err)
	}
	bearer := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(raw)), "Authorization:"))
	if !strings.HasPrefix(bearer, "Bearer ") {
		die("header file has no Authorization: Bearer line")
	}

	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12})))
	if err != nil {
		die("dial: %v", err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(metadata.AppendToOutgoingContext(context.Background(), "authorization", bearer), 30*time.Second)
	defer cancel()
	client := pb.NewAuditServiceClient(conn)

	resp, err := client.GetAuditLogs(ctx, &pb.GetAuditLogsRequest{PageSize: 5})
	if err != nil {
		die("GetAuditLogs: %v", err)
	}
	unary := "none"
	if n := resp.GetIntegrityNotice(); n != nil {
		unary = n.GetMessage()
	}
	fmt.Printf("unary: %s\n", unary)

	stream, err := client.StreamAuditLogs(ctx, &pb.StreamAuditLogsRequest{})
	if err != nil {
		die("StreamAuditLogs: %v", err)
	}
	hdr, err := stream.Header()
	if err != nil {
		die("StreamAuditLogs header: %v", err)
	}
	streamNotice := "none"
	if v := hdr.Get("keyorix-audit-integrity-notice-bin"); len(v) > 0 {
		var n pb.AuditIntegrityNotice
		if err := proto.Unmarshal([]byte(v[0]), &n); err != nil {
			die("StreamAuditLogs notice header does not parse: %v", err)
		}
		streamNotice = n.GetMessage()
	}
	fmt.Printf("stream: %s\n", streamNotice)
}
