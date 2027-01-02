package middleware

// ADMISSION-TESTS-1 item 4: server.admission.enabled false is a true no-op on REST.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/config"
)

// TestAdmission_DisabledIsTheNextHandlerItself: with server.admission.enabled
// false the middleware returns the next handler unchanged, so a request costs no
// allocation, goroutine or metric; an enabled block with enabled false is the
// same however it is filled in.
func TestAdmission_DisabledIsTheNextHandlerItself(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	for _, cfg := range []*config.AdmissionConfig{
		{},
		{MaxInFlight: 1},
		{MaxInFlight: -1, MaxWait: "bogus", MaxWaiting: -1},
	} {
		h := Admission(cfg)(next)
		hf, ok := h.(http.HandlerFunc)
		require.True(t, ok, "disabled Admission wrapped the handler in %T", h)
		require.Equal(t, reflect.ValueOf(next).Pointer(), reflect.ValueOf(hf).Pointer(), "disabled Admission must return next itself")
	}
	h := Admission(&config.AdmissionConfig{MaxInFlight: 1})(next)
	req := admissionTestReq(context.Background())
	w := httptest.NewRecorder()
	g := runtime.NumGoroutine()
	require.Zero(t, testing.AllocsPerRun(1000, func() { h.ServeHTTP(w, req) }), "disabled admission must not allocate per request")
	require.LessOrEqual(t, runtime.NumGoroutine(), g)
}
