package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/admission"
	"github.com/keyorixhq/keyorix/internal/config"
)

func admissionTestCfg() *config.AdmissionConfig {
	return &config.AdmissionConfig{Enabled: true, MaxInFlight: 1, MaxWait: "20ms"}
}

func admissionTestReq(ctx context.Context) *http.Request {
	ctx = context.WithValue(ctx, userContextKey, &UserContext{UserID: 1})
	return httptest.NewRequest(http.MethodGet, "/api/v1/x", nil).WithContext(ctx)
}

// admissionServe runs h for one request and reports its status.
func admissionServe(h http.Handler, r *http.Request) int {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code
}

// TestAdmission_AdmittedRequestIsNeverCancelled: an admitted request runs to its
// end while every later request is refused, and admission adds no deadline and
// no cancellation to its context.
func TestAdmission_AdmittedRequestIsNeverCancelled(t *testing.T) {
	entered, finish := make(chan struct{}), make(chan struct{})
	var ctxErr error
	var hasDeadline bool
	h := Admission(admissionTestCfg())(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Hold") == "" {
			w.WriteHeader(http.StatusOK)
			return
		}
		_, hasDeadline = r.Context().Deadline()
		close(entered)
		<-finish
		ctxErr = r.Context().Err()
		w.WriteHeader(http.StatusOK)
	}))

	held := admissionTestReq(context.Background())
	held.Header.Set("X-Hold", "1")
	done := make(chan int, 1)
	go func() { done <- admissionServe(h, held) }()
	<-entered
	for i := range 5 {
		require.Equal(t, http.StatusServiceUnavailable, admissionServe(h, admissionTestReq(context.Background())), "request %d over the limit", i+1)
	}
	close(finish)
	require.Equal(t, http.StatusOK, <-done, "the admitted request completes")
	require.NoError(t, ctxErr, "the admitted request's context is never cancelled by admission")
	require.False(t, hasDeadline, "admission adds no deadline")
	require.Equal(t, http.StatusOK, admissionServe(h, admissionTestReq(context.Background())), "its slot is free again")
}

// TestAdmission_SlotReleasedOnPanicAndAfterDeadline: a handler that panics, and
// one that runs until its request deadline (the 60 s Timeout middleware, short
// here), both give the slot back.
func TestAdmission_SlotReleasedOnPanicAndAfterDeadline(t *testing.T) {
	h := Admission(admissionTestCfg())(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("X-Mode") {
		case "panic":
			panic("handler panic")
		case "deadline":
			<-r.Context().Done()
			w.WriteHeader(http.StatusGatewayTimeout)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	recovered := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if recover() != nil {
				w.WriteHeader(http.StatusInternalServerError)
			}
		}()
		h.ServeHTTP(w, r)
	})

	p := admissionTestReq(context.Background())
	p.Header.Set("X-Mode", "panic")
	require.Equal(t, http.StatusInternalServerError, admissionServe(recovered, p))
	require.Equal(t, http.StatusOK, admissionServe(h, admissionTestReq(context.Background())), "slot released after the panic")

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	d := admissionTestReq(ctx)
	d.Header.Set("X-Mode", "deadline")
	require.Equal(t, http.StatusGatewayTimeout, admissionServe(h, d))
	require.Equal(t, http.StatusOK, admissionServe(h, admissionTestReq(context.Background())), "slot released after the deadline")
}

// An unauthenticated request (no principal in the context) never asks the
// limiter: it runs even while every slot is held. On /api/v1 Authentication has
// answered it 401 before this point; the router test pins that.
func TestAdmission_NoPrincipalTakesNoSlot(t *testing.T) {
	cfg := admissionTestCfg()
	release, r := admission.For(cfg).Admit(context.Background(), admission.HTTP, admission.Normal)
	require.Equal(t, admission.Admitted, r)
	defer release()
	var wg sync.WaitGroup
	h := Admission(cfg)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	for range 20 {
		wg.Go(func() {
			assert.Equal(t, http.StatusOK, admissionServe(h, httptest.NewRequest(http.MethodGet, "/api/v1/x", nil)))
		})
	}
	wg.Wait()
}

// Disabled (the default) is a pass-through: no limiter is built.
func TestAdmission_DisabledIsPassThrough(t *testing.T) {
	require.Nil(t, admission.For(&config.AdmissionConfig{MaxInFlight: 1}))
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	h := Admission(&config.AdmissionConfig{MaxInFlight: 1})(next)
	for range 10 {
		require.Equal(t, http.StatusTeapot, admissionServe(h, admissionTestReq(context.Background())))
	}
}
