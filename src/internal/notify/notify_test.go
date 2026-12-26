package notify

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/patrolon/patrolon-protocol/relayapi"
)

func TestRetryIn(t *testing.T) {
	tests := []struct {
		attempts int
		err      error
		want     time.Duration
	}{
		{0, nil, 5 * time.Second},
		{3, nil, 40 * time.Second},
		{50, nil, 15 * time.Minute},
		{0, &statusError{status: 429, retryAfter: 2 * time.Minute}, 2 * time.Minute},
		{5, &statusError{status: 429, retryAfter: time.Second}, 160 * time.Second},
	}
	for _, tt := range tests {
		if got := retryIn(tt.attempts, tt.err); got != tt.want {
			t.Errorf("retryIn(%d, %v) = %s, want %s", tt.attempts, tt.err, got, tt.want)
		}
	}
}

func TestPostReportsReasonWithoutURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":"quota_exceeded"}`))
	}))
	s := New(nil, nil)
	err := s.post(t.Context(), srv.URL+"/bot123:SECRET/x", []byte("{}"), nil, nil)
	if err == nil || err.Error() != "server answered 429 (quota_exceeded)" || retryIn(0, err) != 30*time.Second {
		t.Fatalf("post = %v", err)
	}
	srv.Close()
	err = s.post(t.Context(), srv.URL+"/bot123:SECRET/x", []byte("{}"), nil, nil)
	if err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("unreachable post = %v", err)
	}
}

func TestFitStaysWithinTheRelayLimit(t *testing.T) {
	n := relayapi.Notification{Title: strings.Repeat("ş", 3000), Body: strings.Repeat("x", 9000), Severity: "critical"}
	ciphertext, err := fit(make([]byte, 32), n)
	if err != nil || len(ciphertext) > relayapi.MaxCiphertext {
		t.Fatalf("len = %d, %v", len(ciphertext), err)
	}
	if _, err := base64.StdEncoding.DecodeString(ciphertext); err != nil {
		t.Error(err)
	}
}
