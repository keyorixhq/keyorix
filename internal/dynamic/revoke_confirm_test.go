package dynamic

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/v2/bson"
)

// Issue #5597: a "not found" answer to a revoke is only a confirmed revocation once it
// is confirmed to come from the real API / database. These tests drive both engines
// through that rule. They do not verify a real API server or a real mongod.

const k8sVersionBody = `{"major":"1","minor":"30","gitVersion":"v1.30.2","gitCommit":"abc","goVersion":"go1.22","platform":"linux/amd64"}`

type k8sAnswer struct {
	status int
	body   string
}

func k8sRevokeStub(t *testing.T, del, get, version k8sAnswer) *KubernetesEngine {
	t.Helper()
	return k8sStubEngine(t, func(w http.ResponseWriter, r *http.Request) {
		a := del
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/version":
			a = version
		case r.Method == http.MethodGet:
			a = get
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(a.status)
		_, _ = w.Write([]byte(a.body))
	})
}

func TestK8sRevoke404Confirmation(t *testing.T) {
	nf := k8sAnswer{404, k8sNotFoundStatusBody}
	bare := k8sAnswer{404, ""}
	ver := k8sAnswer{200, k8sVersionBody}
	secret := k8sAnswer{200, `{"kind":"Secret","metadata":{"name":"x"}}`}
	cases := []struct {
		name            string
		del, get, vers  k8sAnswer
		wantUnconfirmed bool
		wantErr         bool
	}{
		{"control: DELETE and GET both answer NotFound Status", nf, nf, bare, false, false},
		{"forged NotFound Status on DELETE, GET and /version are not the API", nf, bare, bare, true, true},
		{"forged NotFound Status on DELETE, GET denied, /version is not the API", nf, k8sAnswer{403, ""}, bare, true, true},
		{"bare 404 on DELETE, nothing confirms", bare, bare, bare, true, true},
		{"bare 404 on DELETE, GET and /version both bare", bare, bare, k8sAnswer{200, `<html>ok</html>`}, true, true},
		{"bare 404 on DELETE, even though GET and /version look like the API", bare, nf, ver, true, true},
		{"NotFound Status on DELETE, GET denied (RBAC), /version answers like an API server", nf, k8sAnswer{403, ""}, ver, false, false},
		{"NotFound Status on DELETE, GET 401, /version answers like an API server", nf, k8sAnswer{401, ""}, ver, false, false},
		{"NotFound Status on DELETE but the GET finds the Secret", nf, secret, bare, true, true},
		{"NotFound Status on DELETE, GET bare 404 contradicts it, /version answers like an API server", nf, bare, ver, true, true},
		{"NotFound Status on DELETE, GET 500, /version answers like an API server", nf, k8sAnswer{500, ""}, ver, true, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := k8sRevokeStub(t, c.del, c.get, c.vers)
			err := e.Revoke(context.Background(), k8sStubDSN, "keyorix-dyn-abc")
			if (err != nil) != c.wantErr {
				t.Fatalf("Revoke error = %v, want error: %v", err, c.wantErr)
			}
			if got := errors.Is(err, ErrRevokeUnconfirmed); got != c.wantUnconfirmed {
				t.Fatalf("errors.Is(err, ErrRevokeUnconfirmed) = %v, want %v (err %v)", got, c.wantUnconfirmed, err)
			}
		})
	}
}

// fakeMongoByCommand answers hello normally and every other command by the first
// key of respByCmd that its wire body contains (default {ok:1}).
func fakeMongoByCommand(t *testing.T, respByCmd map[string]bson.D) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	serve := func(conn net.Conn) {
		defer conn.Close() //nolint:errcheck
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
		for {
			hdr := make([]byte, 16)
			if _, err := io.ReadFull(conn, hdr); err != nil {
				return
			}
			total := int(binary.LittleEndian.Uint32(hdr[0:4]))
			reqID := int32(binary.LittleEndian.Uint32(hdr[4:8]))
			if total < 16 {
				return
			}
			body := make([]byte, total-16)
			if _, err := io.ReadFull(conn, body); err != nil {
				return
			}
			resp := bsonDocOK()
			if isHelloCommand(body) {
				resp = bsonDocHello()
			} else {
				for k, d := range respByCmd {
					if strings.Contains(string(body), k) {
						resp, err = bson.Marshal(d)
						require.NoError(t, err)
						break
					}
				}
			}
			if err := writeOPMsgWithBody(conn, reqID, resp); err != nil {
				return
			}
		}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return fmt.Sprintf("mongodb://127.0.0.1:%s/admin?directConnection=true&serverSelectionTimeoutMS=5000", port)
}

func TestMongoRevokeUserNotFoundConfirmation(t *testing.T) {
	notFound := bson.D{{Key: "ok", Value: 0.0}, {Key: "code", Value: int32(11)}, {Key: "codeName", Value: "UserNotFound"}, {Key: "errmsg", Value: "user not found"}}
	cases := []struct {
		name            string
		usersInfo       bson.D
		wantUnconfirmed bool
	}{
		{"control: usersInfo confirms the user is absent", bson.D{{Key: "users", Value: bson.A{}}, {Key: "ok", Value: 1.0}}, false},
		{"usersInfo still lists the user", bson.D{{Key: "users", Value: bson.A{bson.D{{Key: "user", Value: "kx_dyn_validname123"}}}}, {Key: "ok", Value: 1.0}}, true},
		{"usersInfo fails", bson.D{{Key: "ok", Value: 0.0}, {Key: "code", Value: int32(13)}, {Key: "codeName", Value: "Unauthorized"}, {Key: "errmsg", Value: "not authorized"}}, true},
		{"usersInfo answers ok without a users array", bson.D{{Key: "ok", Value: 1.0}}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			uri := fakeMongoByCommand(t, map[string]bson.D{"dropUser": notFound, "usersInfo": c.usersInfo})
			e := &MongoEngine{allowPrivateNetwork: true, allowInsecureTransport: true}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			err := e.Revoke(ctx, uri, "kx_dyn_validname123")
			if got := errors.Is(err, ErrRevokeUnconfirmed); got != c.wantUnconfirmed {
				t.Fatalf("errors.Is(err, ErrRevokeUnconfirmed) = %v, want %v (err %v)", got, c.wantUnconfirmed, err)
			}
			if (err != nil) != c.wantUnconfirmed {
				t.Fatalf("Revoke error = %v, want error: %v", err, c.wantUnconfirmed)
			}
		})
	}
}
