package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/patrolon/patrolon-core/src/internal/auth"

	"github.com/patrolon/patrolon-protocol/restapi"
)

type pingFunc func(context.Context) error

func (f pingFunc) Ping(ctx context.Context) error { return f(ctx) }

var discard = slog.New(slog.DiscardHandler)

func TestRoutes(t *testing.T) {
	up := pingFunc(func(context.Context) error { return nil })
	down := pingFunc(func(context.Context) error { return errors.New("secret dsn detail") })
	info := restapi.Info{Version: "1.2.3", APIVersion: 1}

	tests := []struct {
		name string
		db   Pinger
		path string
		code int
		body string
	}{
		{"healthz", down, "/healthz", http.StatusOK, `{"status":"ok"}`},
		{"ready", up, "/readyz", http.StatusOK, `{"status":"ok"}`},
		{"not ready", down, "/readyz", http.StatusServiceUnavailable, `{"status":"unavailable"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			NewRouter(Deps{Log: discard, DB: tt.db, Info: info}).ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, tt.path, nil))
			if rec.Code != tt.code || rec.Body.String() != tt.body+"\n" {
				t.Errorf("got %d %q, want %d %q", rec.Code, rec.Body.String(), tt.code, tt.body)
			}
		})
	}

	t.Run("info", func(t *testing.T) {
		rec := httptest.NewRecorder()
		NewRouter(Deps{Log: discard, DB: up, Info: info}).ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/info", nil))
		var got restapi.Info
		if err := json.NewDecoder(rec.Body).Decode(&got); err != nil {
			t.Fatal(err)
		}
		if rec.Code != http.StatusOK || got != info {
			t.Errorf("got %d %+v, want %+v", rec.Code, got, info)
		}
	})
}

func TestServeFinishesRequestsOnShutdown(t *testing.T) {
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started, release := make(chan struct{}), make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		<-release
		_, _ = io.WriteString(w, "done")
	})

	ctx, cancel := context.WithCancel(t.Context())
	served := make(chan error, 1)
	go func() { served <- Serve(ctx, l, handler, 5*time.Second, discard) }()

	body := make(chan string, 1)
	go func() {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+l.Addr().String(), nil)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			body <- err.Error()
			return
		}
		defer func() { _ = res.Body.Close() }()
		b, _ := io.ReadAll(res.Body)
		body <- string(b)
	}()

	<-started
	cancel()
	close(release)

	if got := <-body; got != "done" {
		t.Errorf("body = %q, want done", got)
	}
	if err := <-served; err != nil {
		t.Errorf("Serve() = %v", err)
	}
}

func TestClientIP(t *testing.T) {
	s := &server{Deps: Deps{TrustedProxies: []netip.Prefix{
		netip.MustParsePrefix("172.30.57.6/32"), netip.MustParsePrefix("172.18.0.2/32"),
	}}}
	tests := []struct {
		name, peer, forwarded, real, want string
	}{
		{"direct client cannot forge", "203.0.113.9", "198.51.100.1", "198.51.100.1", "203.0.113.9"},
		{"one proxy", "172.30.57.6", "203.0.113.9", "", "203.0.113.9"},
		{"two proxies", "172.30.57.6", "203.0.113.9, 172.18.0.2", "172.18.0.2", "203.0.113.9"},
		{"client prefix is ignored", "172.30.57.6", "1.2.3.4, 203.0.113.9, 172.18.0.2", "", "203.0.113.9"},
		{"admin already resolved the client", "172.30.57.6", "203.0.113.9, 203.0.113.9", "203.0.113.9", "203.0.113.9"},
		{"real ip when no chain", "172.30.57.6", "", "203.0.113.9", "203.0.113.9"},
		{"only proxies", "172.30.57.6", "172.18.0.2", "", "172.18.0.2"},
		{"garbage", "172.30.57.6", "nonsense", "", "172.30.57.6"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			r.RemoteAddr = tt.peer + ":1234"
			if tt.forwarded != "" {
				r.Header.Set("X-Forwarded-For", tt.forwarded)
			}
			if tt.real != "" {
				r.Header.Set("X-Real-IP", tt.real)
			}
			if got := s.clientIP(r); got != tt.want {
				t.Errorf("clientIP = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestLogout(t *testing.T) {
	const admin = "an-admin-token-of-some-length"
	sessions := auth.NewSessions(&auth.Registry{}, admin)
	token, err := sessions.Admin(t.Context(), restapi.AdminTokenRequest{AdminToken: admin})
	if err != nil {
		t.Fatal(err)
	}
	router := NewRouter(Deps{Log: slog.New(slog.DiscardHandler), Sessions: sessions})
	logout := func(header string) int {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/auth/logout", nil)
		if header != "" {
			r.Header.Set("Authorization", header)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w.Code
	}
	if got := logout(""); got != http.StatusUnauthorized {
		t.Errorf("without a token = %d", got)
	}
	if got := logout("Bearer " + token.AccessToken); got != http.StatusNoContent {
		t.Fatalf("logout = %d", got)
	}
	if _, err := sessions.Lookup(t.Context(), token.AccessToken); !errors.Is(err, auth.ErrUnauthorized) {
		t.Errorf("token still works: %v", err)
	}
}
