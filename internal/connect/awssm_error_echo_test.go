//go:build !noaws

package connect

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
)

// awsEchoCanary stands for a real secret value (or any text from the response): the
// endpoint answers in a shape the SDK cannot decode, or with an API error that carries it,
// which makes the SDK put the text into its error.
const awsEchoCanary = "kx-awssm-echo-canary-8d41e7"

// awssmClientAt builds the real SDK client the connector uses, with the production HTTP
// client (awsSMHTTPClient), pointed at a local endpoint.
func awssmClientAt(url string) smSecretGetter {
	return secretsmanager.New(secretsmanager.Options{
		Region:           "us-east-1",
		BaseEndpoint:     aws.String(url),
		Credentials:      aws.AnonymousCredentials{},
		HTTPClient:       awsSMHTTPClient(),
		RetryMaxAttempts: 1,
	})
}

func awssmConnectorAt(url string) *AWSSecretsManagerConnector {
	c := NewAWSSecretsManagerConnector("echo", "us-east-1", "", nil)
	c.newClient = func(context.Context, string) (smSecretGetter, error) { return awssmClientAt(url), nil }
	return c
}

// TestAWSSM_SDKErrorDoesNotEchoResponseBody pins the error text GetSecret returns when the
// endpoint answers with a body the SDK cannot decode, or with an API error (KFZ-2026-191,
// HK-AWSSM-DESERIALIZE-ECHO). The SDK's deserialization error quotes the body, and for
// GetSecretValue that body is the secret value; ReadFederatedSecret logs the error text.
// GetSecret must report the status only. The assertion is on the returned error text (the
// effect), with a positive check that the status is still reported.
func TestAWSSM_SDKErrorDoesNotEchoResponseBody(t *testing.T) {
	for _, tc := range []struct {
		name       string
		status     int
		header     string // X-Amzn-Errortype; awsJson1_1 prefers it over the body __type
		body       string
		wantStatus string
	}{
		{"undecodable 200 body: a JSON string", 200, "", `"` + awsEchoCanary + `"`, "status 200"},
		{"API error carrying the text in its message", 400, "",
			`{"__type":"ResourceNotFoundException","Message":"` + awsEchoCanary + `"}`, "status 400"},
		{"API error carrying the text in the body __type", 400, "",
			`{"__type":"` + awsEchoCanary + `","Message":"x"}`, "status 400"},
		{"API error carrying the text in the error-type header", 400, awsEchoCanary,
			`{"__type":"ResourceNotFoundException","Message":"x"}`, "status 400"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/x-amz-json-1.1")
				if tc.header != "" {
					w.Header().Set("X-Amzn-Errortype", tc.header)
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			_, err := awssmConnectorAt(srv.URL).GetSecret(t.Context(), "app/db")
			if err == nil {
				t.Fatal("GetSecret succeeded against an undecodable or failing response")
			}
			if strings.Contains(err.Error(), awsEchoCanary) {
				t.Fatalf("response text was echoed into the returned error: %v", err)
			}
			if !strings.Contains(err.Error(), tc.wantStatus) {
				t.Fatalf("the status is no longer reported (want %q): %v", tc.wantStatus, err)
			}
		})
	}
}

// TestAWSSM_TransportFailuresStayDiagnosable: the SDK wraps send failures in a response
// error with status 0, so the status-only rule must not flatten them. A refused connection
// keeps its cause, and a deadline keeps errors.Is(context.DeadlineExceeded).
func TestAWSSM_TransportFailuresStayDiagnosable(t *testing.T) {
	t.Run("connection refused keeps its cause", func(t *testing.T) {
		srv := httptest.NewServer(http.NotFoundHandler())
		url := srv.URL
		srv.Close() // nothing listens any more
		_, err := awssmConnectorAt(url).GetSecret(t.Context(), "app/db")
		if err == nil || !strings.Contains(err.Error(), "connection refused") {
			t.Fatalf("a refused connection must stay diagnosable, got: %v", err)
		}
	})
	t.Run("deadline keeps errors.Is", func(t *testing.T) {
		release := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
		defer srv.Close()
		defer close(release)
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		_, err := awssmConnectorAt(srv.URL).GetSecret(ctx, "app/db")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("errors.Is(err, DeadlineExceeded) lost: %v", err)
		}
	})
}
