package siem

import (
	"bytes"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// The endpoint of a Splunk HEC style SIEM often carries its credential in the
// userinfo or the query. These markers must never reach a log line or an error.
const (
	markUser  = "USERMARK"
	markPass  = "PASSMARK"
	markToken = "TOKMARK"
	markFrag  = "FRAGMARK"
)

func markedEndpoint(base string) string {
	u, _ := url.Parse(base)
	u.User = url.UserPassword(markUser, markPass)
	u.Path = "/services/collector"
	u.RawQuery = "token=" + markToken
	u.Fragment = markFrag
	return u.String()
}

func assertNoMarkers(t *testing.T, what, text string) {
	t.Helper()
	for _, m := range []string{markUser, markPass, markToken, markFrag} {
		if strings.Contains(text, m) {
			t.Errorf("%s leaks %q: %s", what, m, text)
		}
	}
}

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	orig := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(orig) })
	return &buf
}

// closedEndpoint returns a marked endpoint on a port nothing listens on, so every
// send fails at the transport layer with a *url.Error that embeds the URL.
func closedEndpoint(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.NotFoundHandler())
	base := srv.URL
	srv.Close()
	return markedEndpoint(base)
}

func TestSIEMEndpoint_InsecureSkipVerifyWarningIsRedacted(t *testing.T) {
	buf := captureLog(t)
	srv, _ := newCaptureServer(t, http.StatusOK)
	f, err := New(Config{Enabled: true, Provider: ProviderSplunk, Endpoint: markedEndpoint(srv.URL), Token: "t", InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(f.Close)
	if !strings.Contains(buf.String(), "TLS verification disabled") {
		t.Fatalf("expected the insecure_skip_verify warning, got %q", buf.String())
	}
	assertNoMarkers(t, "insecure_skip_verify warning", buf.String())
}

func TestSIEMEndpoint_PlaintextRefusalAndWarningAreRedacted(t *testing.T) {
	ep := "http://" + markUser + ":" + markPass + "@siem.example.com/hec?token=" + markToken + "#" + markFrag

	_, err := New(Config{Enabled: true, Provider: ProviderSplunk, Endpoint: ep})
	if err == nil {
		t.Fatal("plaintext non-loopback endpoint must be refused")
	}
	assertNoMarkers(t, "plaintext refusal error", err.Error())

	buf := captureLog(t)
	f, err := New(Config{Enabled: true, Provider: ProviderSplunk, Endpoint: ep, AllowInsecureTransport: true})
	if err != nil {
		t.Fatalf("New with AllowInsecureTransport: %v", err)
	}
	t.Cleanup(f.Close)
	if !strings.Contains(buf.String(), "plaintext") {
		t.Fatalf("expected the plaintext warning, got %q", buf.String())
	}
	assertNoMarkers(t, "plaintext warning", buf.String())
}

func TestSIEMEndpoint_TransportErrorIsRedacted(t *testing.T) {
	f, err := New(Config{Enabled: true, Provider: ProviderSplunk, Endpoint: closedEndpoint(t), Token: "t"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(f.Close)

	_, serr := f.send(t.Context(), sampleEvent())
	if serr == nil {
		t.Fatal("expected a transport error")
	}
	assertNoMarkers(t, "send error", serr.Error())
	if ue, ok := errors.AsType[*url.Error](serr); ok {
		t.Errorf("send error still wraps a *url.Error, so the full URL is recoverable: %v", ue.URL)
	}
}

func TestSIEMEndpoint_BuildRequestErrorIsRedacted(t *testing.T) {
	// A control character makes url.Parse (and so http.NewRequest) fail with an error
	// that quotes part of the raw URL.
	ep := "http://" + markUser + ":" + markPass + "@127.0.0.1:1/\x7f?token=" + markToken + "#" + markFrag
	f, err := New(Config{Enabled: true, Provider: ProviderWebhook, Endpoint: ep})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(f.Close)

	_, serr := f.send(t.Context(), sampleEvent())
	if serr == nil {
		t.Fatal("expected a request-build error")
	}
	assertNoMarkers(t, "build error", serr.Error())
}

func TestSIEMEndpoint_DeliveryFailureLogIsRedacted(t *testing.T) {
	buf := captureLog(t)
	f, err := newForwarder(Config{Enabled: true, Provider: ProviderSplunk, Endpoint: closedEndpoint(t), Token: "t"}, time.Millisecond)
	if err != nil {
		t.Fatalf("newForwarder: %v", err)
	}
	t.Cleanup(f.Close)

	f.deliver(sampleEvent())

	if !strings.Contains(buf.String(), "failed to forward audit event") {
		t.Fatalf("expected the delivery failure log line, got %q", buf.String())
	}
	assertNoMarkers(t, "delivery failure log", buf.String())
}
