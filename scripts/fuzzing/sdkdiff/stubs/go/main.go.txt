// Command stub is the Go-SDK leg of the cross-SDK differential: one JSON
// request on stdin, one JSON response on stdout. It calls the SDK and never
// prints the token (or anything from the request but the operation name).
//
// The module path of the SDK is resolved through a replace directive that the
// harness writes into a temporary go.mod (-modfile), so the stub builds against
// whichever checkout (or planted copy) it is pointed at.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	keyorix "github.com/keyorixhq/keyorix-sdks/go"
)

type request struct {
	Op          string `json:"op"`
	Server      string `json:"server"`
	Token       string `json:"token"`
	Project     string `json:"project"`
	Environment string `json:"environment"`
	Name        string `json:"name"`
	Value       string `json:"value"`
	Description string `json:"description"`
}

type response struct {
	Status     string `json:"status"` // ok | error | absent
	Class      string `json:"class,omitempty"`
	HTTPStatus int    `json:"http_status,omitempty"`
	Native     string `json:"native,omitempty"`
	ID         uint   `json:"id,omitempty"`
	ValueSha   string `json:"value_sha,omitempty"`
	Count      int    `json:"count"`
}

func sha(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:6])
}

func classify(err error) response {
	r := response{Status: "error", Class: "other", Native: "error"}
	var api *keyorix.APIError
	if errors.As(err, &api) {
		r.HTTPStatus = api.StatusCode
	}
	var (
		auth  *keyorix.AuthError
		forb  *keyorix.ForbiddenError
		nf    *keyorix.NotFoundError
		snf   *keyorix.SecretNotFoundError
		exist *keyorix.SecretAlreadyExistsError
	)
	switch {
	case errors.As(err, &auth):
		r.Class, r.Native = "auth", "AuthError"
	case errors.As(err, &forb):
		r.Class, r.Native = "forbidden", "ForbiddenError"
	case errors.As(err, &exist):
		r.Class, r.Native = "conflict", "SecretAlreadyExistsError"
	case errors.As(err, &snf):
		r.Class, r.Native = "not_found", "SecretNotFoundError"
	case errors.As(err, &nf):
		r.Class, r.Native = "not_found", "NotFoundError"
	case r.HTTPStatus == 400 || r.HTTPStatus == 422:
		r.Class, r.Native = "validation", "APIError"
	}
	return r
}

func main() {
	in, err := io.ReadAll(io.LimitReader(os.Stdin, 8<<20))
	var q request
	if err != nil || json.Unmarshal(in, &q) != nil {
		json.NewEncoder(os.Stdout).Encode(map[string]string{"driver_error": "bad request"})
		os.Exit(2)
	}
	c, err := keyorix.New(q.Server, q.Token, keyorix.WithTimeout(30*time.Second))
	if err != nil {
		out(response{Status: "error", Class: "other", Native: "construct"})
		return
	}
	ctx := context.Background()
	proj, env := keyorix.ProjectByName(q.Project), keyorix.EnvironmentByName(q.Environment)
	switch q.Op {
	case "create_secret":
		var opts []keyorix.SecretOption
		if q.Description != "" {
			opts = append(opts, keyorix.WithSecretDescription(q.Description))
		}
		s, err := c.CreateSecret(ctx, proj, env, q.Name, q.Value, opts...)
		if err != nil {
			out(classify(err))
			return
		}
		out(response{Status: "ok", ID: s.ID})
	case "update_secret":
		s, err := c.UpdateSecret(ctx, proj, env, q.Name, q.Value)
		if err != nil {
			out(classify(err))
			return
		}
		out(response{Status: "ok", ID: s.ID})
	case "get_secret":
		v, err := c.GetSecretScoped(ctx, q.Name, proj, env)
		if err != nil {
			out(classify(err))
			return
		}
		out(response{Status: "ok", ValueSha: sha(v)})
	case "delete_secret":
		if _, err := c.DeleteSecret(ctx, proj, env, q.Name); err != nil {
			out(classify(err))
			return
		}
		out(response{Status: "ok"})
	case "list_secrets":
		l, err := c.ListSecretsScoped(ctx, proj, env)
		if err != nil {
			out(classify(err))
			return
		}
		out(response{Status: "ok", Count: len(l)})
	default:
		out(response{Status: "absent"})
	}
}

func out(r response) { json.NewEncoder(os.Stdout).Encode(r) }
