// Package httpapi serves the REST endpoints of Core and upgrades WebSockets.
package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/patrolon/patrolon-protocol/envelope"
	"github.com/patrolon/patrolon-protocol/ingest"
	"github.com/patrolon/patrolon-protocol/restapi"

	"github.com/patrolon/patrolon-core/src/internal/auth"
	"github.com/patrolon/patrolon-core/src/internal/store"
)

const (
	maxRequestBytes = 1 << 20
	readyTimeout    = 2 * time.Second
)

// Pinger reports whether a dependency is reachable.
type Pinger interface {
	Ping(ctx context.Context) error
}

// Streams runs accepted WebSocket connections.
type Streams interface {
	ServeStream(ctx context.Context, conn *websocket.Conn, who auth.Identity, ip string)
	ServeAgent(ctx context.Context, conn *websocket.Conn, who auth.Identity, ip string)
}

// Ingest accepts the data of custom sources.
type Ingest interface {
	CustomResources(ctx context.Context, keyID string, in []ingest.Resource) error
	DeleteCustomResource(ctx context.Context, keyID, externalID string) error
	CustomEvents(ctx context.Context, keyID string, in ingest.Events) error
	CustomMetrics(ctx context.Context, keyID string, in ingest.Metrics) error
}

// Deps are the collaborators of the router.
type Deps struct {
	Log            *slog.Logger
	DB             Pinger
	Info           restapi.Info
	Registry       *auth.Registry
	Sessions       *auth.Sessions
	Streams        Streams
	Ingest         Ingest
	TrustedProxies []netip.Prefix
	// Audit records administrator actions; optional.
	Audit func(ctx context.Context, action, ip string)
	// Base is cancelled when the server stops; it ends the WebSockets.
	Base context.Context
}

type server struct {
	Deps
	adminLimit, adminTotalLimit, passwordLimit, pairLimit, authLimit, ingestLimit *auth.Limiter
	codeGuard                                                                     *auth.FailureGuard
}

// NewRouter builds the HTTP handler.
func NewRouter(d Deps) http.Handler {
	if d.Base == nil {
		d.Base = context.Background()
	}
	s := &server{
		Deps:       d,
		adminLimit: auth.NewLimiter(5, 12*time.Second),
		// Guesses of all unknown clients together, password and token apart.
		adminTotalLimit: auth.NewLimiter(30, 2*time.Second),
		// Password changes; only a signed in administrator reaches it.
		passwordLimit: auth.NewLimiter(5, 12*time.Second),
		pairLimit:     auth.NewLimiter(5, 12*time.Second),
		authLimit:     auth.NewLimiter(30, time.Second),
		ingestLimit:   auth.NewLimiter(120, 100*time.Millisecond),
		// Five failed codes per client, as long as a code lives.
		codeGuard: auth.NewFailureGuard(5, 1000, 5*time.Minute),
	}
	r := chi.NewRouter()
	r.Use(middleware.RequestID, requestLogger(d.Log), middleware.Recoverer, middleware.RequestSize(maxRequestBytes))

	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, status{Status: "ok"})
	})
	r.Get("/readyz", func(w http.ResponseWriter, req *http.Request) {
		ctx, cancel := context.WithTimeout(req.Context(), readyTimeout)
		defer cancel()
		if err := d.DB.Ping(ctx); err != nil {
			d.Log.Warn("readiness check failed", "error", err)
			writeJSON(w, http.StatusServiceUnavailable, status{Status: "unavailable"})
			return
		}
		writeJSON(w, http.StatusOK, status{Status: "ok"})
	})
	r.Route("/api/v1", func(r chi.Router) {
		r.Get("/info", func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusOK, d.Info)
		})
		r.With(s.limit(s.pairLimit)).Post("/pairing", s.pairing)
		r.With(s.limit(s.authLimit)).Post("/auth/challenge", s.challenge)
		r.With(s.limit(s.authLimit)).Post("/auth/token", s.token)
		r.Post("/auth/admin", s.admin)
		r.With(s.limit(s.authLimit)).Get("/auth/admin/status", s.adminStatus)
		r.Put("/auth/admin/password", s.adminPassword)
		r.With(s.limit(s.authLimit)).Post("/auth/logout", s.logout)
		r.Get("/stream", s.upgrade([]string{auth.KindDevice, auth.KindAdmin}, func() serve { return d.Streams.ServeStream }))
		r.Get("/agent/connect", s.upgrade([]string{auth.KindAgent}, func() serve { return d.Streams.ServeAgent }))
		r.Route("/ingest", func(r chi.Router) {
			r.Use(s.apiKey)
			r.Post("/events", accept(s, func(ctx context.Context, in ingest.Events) error {
				return d.Ingest.CustomEvents(ctx, keyID(ctx), in)
			}))
			r.Post("/metrics", accept(s, func(ctx context.Context, in ingest.Metrics) error {
				return d.Ingest.CustomMetrics(ctx, keyID(ctx), in)
			}))
			r.Put("/resources", accept(s, func(ctx context.Context, in ingest.Resources) error {
				return d.Ingest.CustomResources(ctx, keyID(ctx), in.Resources)
			}))
			r.Delete("/resources/{externalId}", s.deleteResource)
		})
	})
	return r
}

type status struct {
	Status string `json:"status"`
}

func writeJSON(w http.ResponseWriter, code int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	// The header is already sent; a failed write means the client is gone.
	_ = json.NewEncoder(w).Encode(body)
}

func writeError(w http.ResponseWriter, code int, errCode, message string) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, code, envelope.Error{Code: errCode, Message: message})
}

func (s *server) fail(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, auth.ErrUnauthorized), errors.Is(err, auth.ErrCode):
		writeError(w, http.StatusUnauthorized, envelope.CodeUnauthorized, err.Error())
	case errors.Is(err, store.ErrInvalid):
		writeError(w, http.StatusBadRequest, envelope.CodeBadRequest, err.Error())
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, envelope.CodeNotFound, "not found")
	default:
		s.Log.Error("request failed", "path", r.URL.Path, "error", err)
		writeError(w, http.StatusInternalServerError, envelope.CodeInternal, "internal error")
	}
}

func (s *server) trusted(addr netip.Addr) bool {
	return slices.ContainsFunc(s.TrustedProxies, func(p netip.Prefix) bool { return p.Contains(addr) })
}

// clientIP reads forwarding headers only from a configured proxy. In
// X-Forwarded-For the client is the rightmost address that is not a proxy;
// anything left of it was written by the client and is ignored.
func (s *server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	peer = peer.Unmap()
	if !s.trusted(peer) {
		return peer.String()
	}
	chain := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	client := peer
	for i := len(chain) - 1; i >= 0 && s.trusted(client); i-- {
		next, err := netip.ParseAddr(strings.TrimSpace(chain[i]))
		if err != nil {
			break
		}
		client = next.Unmap()
	}
	if client == peer {
		if single, err := netip.ParseAddr(r.Header.Get("X-Real-IP")); err == nil {
			return single.Unmap().String()
		}
	}
	return client.String()
}

// source is the key of every limit: the client address, or its IPv6 /64.
func (s *server) source(r *http.Request) string {
	return auth.SourceKey(s.clientIP(r))
}

func tooMany(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "12")
	writeError(w, http.StatusTooManyRequests, envelope.CodeForbidden, "too many requests")
}

func (s *server) limit(l *auth.Limiter) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !l.Allow(s.source(r)) {
				tooMany(w)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, envelope.CodeBadRequest, "malformed or oversized body")
		return false
	}
	return true
}

func (s *server) respond(w http.ResponseWriter, r *http.Request, body any, err error) {
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, body)
}

func (s *server) pairing(w http.ResponseWriter, r *http.Request) {
	var req restapi.PairingRequest
	if !decode(w, r, &req) {
		return
	}
	source := s.source(r)
	if !s.codeGuard.Allow(source) {
		w.Header().Set("Retry-After", "300")
		writeError(w, http.StatusTooManyRequests, envelope.CodeForbidden, "too many failed codes")
		return
	}
	res, err := s.Registry.Pair(r.Context(), req)
	// Only a wrong code counts against the source.
	if !errors.Is(err, auth.ErrCode) {
		s.codeGuard.Succeeded(source)
	}
	s.respond(w, r, res, err)
}

func (s *server) challenge(w http.ResponseWriter, r *http.Request) {
	var req restapi.ChallengeRequest
	if decode(w, r, &req) {
		proof, err := s.Registry.ProveCore(req.ClientNonce)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		c, err := s.Sessions.Challenge(req.ID, s.source(r))
		s.respond(w, r, restapi.ChallengeResponse{Challenge: c, CoreSignature: proof}, err)
	}
}

func (s *server) token(w http.ResponseWriter, r *http.Request) {
	var req restapi.TokenRequest
	if decode(w, r, &req) {
		res, err := s.Sessions.Token(r.Context(), req)
		s.respond(w, r, res, err)
	}
}

// deviceCookie marks a browser that has signed in, so that strangers who use up
// the shared limits cannot lock it out.
const deviceCookie = "patrolon_device"

// allowAdmin limits sign in attempts. A browser with a valid device cookie has
// its own bucket. Everyone else is limited per address and, for requests that
// test a secret, in total.
func (s *server) allowAdmin(r *http.Request, req restapi.AdminTokenRequest) (bool, error) {
	if c, err := r.Cookie(deviceCookie); err == nil {
		if nonce, ok := s.Sessions.KnownDevice(r.Context(), c.Value); ok {
			return s.adminLimit.Allow("device:" + nonce), nil
		}
	}
	if !s.adminLimit.Allow(s.source(r)) {
		return false, nil
	}
	guess, err := s.Sessions.Guesses(r.Context(), req)
	if err != nil || guess == "" {
		return err == nil, err
	}
	return s.adminTotalLimit.Allow(guess), nil
}

func (s *server) rememberDevice(w http.ResponseWriter, r *http.Request) {
	value, err := s.Sessions.DeviceCookie(r.Context())
	if err != nil {
		s.Log.Warn("device cookie", "error", err)
	}
	if value == "" {
		return
	}
	// Not Secure: Core is also used over plain HTTP, where the password itself
	// travels the same way.
	// nosemgrep: go.lang.security.audit.net.cookie-missing-secure.cookie-missing-secure
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // see above
		Name: deviceCookie, Value: value, Path: "/api/v1/auth", MaxAge: 180 * 24 * 60 * 60,
		HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
}

func (s *server) audit(r *http.Request, action string) {
	ip := s.clientIP(r)
	s.Log.Info("admin action", "action", action, "ip", ip)
	if s.Audit != nil {
		s.Audit(context.WithoutCancel(r.Context()), action, ip)
	}
}

func (s *server) admin(w http.ResponseWriter, r *http.Request) {
	var req restapi.AdminTokenRequest
	if !decode(w, r, &req) {
		return
	}
	allowed, err := s.allowAdmin(r, req)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !allowed {
		tooMany(w)
		return
	}
	res, err := s.Sessions.Admin(r.Context(), req)
	if err != nil {
		s.Log.Warn("admin login failed", "ip", s.clientIP(r))
	} else {
		switch {
		case req.Password != "":
			s.audit(r, "admin.login.password")
		case s.Sessions.Recovery:
			s.audit(r, "admin.login.recovery_token")
		default:
			s.audit(r, "admin.login.token")
		}
		s.rememberDevice(w, r)
	}
	s.respond(w, r, res, err)
}

func (s *server) adminStatus(w http.ResponseWriter, r *http.Request) {
	res, err := s.Sessions.AdminStatus(r.Context())
	s.respond(w, r, res, err)
}

func (s *server) adminPassword(w http.ResponseWriter, r *http.Request) {
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	// Only an administrator counts against the limit.
	who, err := s.Sessions.Lookup(r.Context(), token)
	if err == nil && who.Kind != auth.KindAdmin {
		err = auth.ErrUnauthorized
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.passwordLimit.Allow("") {
		tooMany(w)
		return
	}
	var req restapi.AdminPasswordRequest
	if !decode(w, r, &req) {
		return
	}
	switch err := s.Sessions.SetAdminPassword(r.Context(), token, req); {
	case errors.Is(err, auth.ErrPasswordLength):
		writeError(w, http.StatusBadRequest, envelope.CodeBadRequest, err.Error())
	// Not 401: the session is fine.
	case errors.Is(err, auth.ErrCurrentPassword):
		s.Log.Warn("admin password change refused", "ip", s.clientIP(r))
		writeError(w, http.StatusForbidden, envelope.CodeForbidden, err.Error())
	case err != nil:
		s.fail(w, r, err)
	default:
		s.audit(r, "admin.password.set")
		s.rememberDevice(w, r)
		w.WriteHeader(http.StatusNoContent)
	}
}

// logout ends the access token that authorizes the request. An unknown token
// gets the same answer.
func (s *server) logout(w http.ResponseWriter, r *http.Request) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || token == "" {
		s.fail(w, r, auth.ErrUnauthorized)
		return
	}
	s.Sessions.Logout(token)
	w.WriteHeader(http.StatusNoContent)
}

func bearerProtocol(r *http.Request) string {
	for _, header := range r.Header.Values("Sec-WebSocket-Protocol") {
		for p := range strings.SplitSeq(header, ",") {
			if token, ok := strings.CutPrefix(strings.TrimSpace(p), restapi.BearerPrefix); ok {
				return token
			}
		}
	}
	return ""
}

type serve func(ctx context.Context, conn *websocket.Conn, who auth.Identity, ip string)

// upgrade authenticates and accepts a WebSocket. Accept rejects a browser
// Origin that differs from the Host.
func (s *server) upgrade(kinds []string, handler func() serve) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		who, err := s.Sessions.Lookup(r.Context(), bearerProtocol(r))
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if !slices.Contains(kinds, who.Kind) {
			writeError(w, http.StatusForbidden, envelope.CodeForbidden, "wrong kind of identity")
			return
		}
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{restapi.Subprotocol}})
		if err != nil {
			s.Log.Debug("websocket accept", "error", err)
			return
		}
		handler()(s.Base, conn, who, s.clientIP(r))
	}
}

// apiKey authenticates custom sources.
func (s *server) apiKey(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.ingestLimit.Allow(s.source(r)) {
			writeError(w, http.StatusTooManyRequests, envelope.CodeForbidden, "too many requests")
			return
		}
		key, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			s.fail(w, r, auth.ErrUnauthorized)
			return
		}
		id, err := s.Registry.UseAPIKey(r.Context(), key)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				err = auth.ErrUnauthorized
			}
			s.fail(w, r, err)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), keyContext{}, id)))
	})
}

type keyContext struct{}

// keyID is the API key that apiKey authenticated.
func keyID(ctx context.Context) string {
	id, _ := ctx.Value(keyContext{}).(string)
	return id
}

func (s *server) deleteResource(w http.ResponseWriter, r *http.Request) {
	external := chi.URLParam(r, "externalId")
	// chi matches the escaped path when the id contains an escaped slash.
	if r.URL.RawPath != "" {
		unescaped, err := url.PathUnescape(external)
		if err != nil {
			s.fail(w, r, store.Invalid("malformed externalId"))
			return
		}
		external = unescaped
	}
	if err := s.Ingest.DeleteCustomResource(r.Context(), keyID(r.Context()), external); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func accept[T any](s *server, store func(context.Context, T) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in T
		if !decode(w, r, &in) {
			return
		}
		if err := store(r.Context(), in); err != nil {
			s.fail(w, r, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// requestLogger logs method, path and result. Query strings and headers are
// left out because they may carry secrets.
func requestLogger(log *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
			start := time.Now()
			next.ServeHTTP(ww, r)
			log.Debug("http request",
				"method", r.Method,
				"path", r.URL.Path,
				"status", ww.Status(),
				"duration", time.Since(start),
				"requestId", middleware.GetReqID(r.Context()),
			)
		})
	}
}
