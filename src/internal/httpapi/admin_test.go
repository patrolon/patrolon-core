package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/argon2"

	"github.com/patrolon/patrolon-protocol/restapi"

	"github.com/patrolon/patrolon-core/src/internal/auth"
	"github.com/patrolon/patrolon-core/src/internal/database"
	"github.com/patrolon/patrolon-core/src/internal/testdb"
	"github.com/patrolon/patrolon-core/src/migrations"
)

func TestAdminPassword(t *testing.T) {
	pool, err := database.Open(t.Context(), testdb.New(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	log := slog.New(slog.DiscardHandler)
	if err := database.Migrate(t.Context(), pool, migrations.FS, log); err != nil {
		t.Fatal(err)
	}
	const token, first, second = "an-admin-token-of-some-length", "first password 1", "second password 2" //nolint:gosec // test values
	registry := &auth.Registry{DB: pool}
	sessions := auth.NewSessions(registry, token)
	sessions.Passwords = registry

	// A new router and address per call keeps the limiters out of the way.
	calls := 0
	call := func(method, path, bearer, body string) *httptest.ResponseRecorder {
		calls++
		r := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
		r.RemoteAddr = "10.0.0." + strconv.Itoa(calls) + ":1"
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		w := httptest.NewRecorder()
		NewRouter(Deps{Log: log, Sessions: sessions}).ServeHTTP(w, r)
		return w
	}
	login := func(body string, want int) string {
		t.Helper()
		w := call(http.MethodPost, "/api/v1/auth/admin", "", body)
		if w.Code != want {
			t.Fatalf("login %s = %d %s, want %d", body, w.Code, w.Body, want)
		}
		var res restapi.TokenResponse
		_ = json.Unmarshal(w.Body.Bytes(), &res)
		return res.AccessToken
	}
	set := func(bearer, body string, want int) {
		t.Helper()
		if w := call(http.MethodPut, "/api/v1/auth/admin/password", bearer, body); w.Code != want {
			t.Fatalf("set %s = %d %s, want %d", body, w.Code, w.Body, want)
		}
	}
	status := func(want string) {
		t.Helper()
		if got := strings.TrimSpace(call(http.MethodGet, "/api/v1/auth/admin/status", "", "").Body.String()); got != want {
			t.Fatalf("status = %s, want %s", got, want)
		}
	}
	byToken := `{"adminToken":"` + token + `"}`
	byPassword := func(p string) string { return `{"password":"` + p + `"}` }

	status(`{"passwordSet":false,"recovery":false}`)
	login(byPassword(first), http.StatusUnauthorized)
	mine, other := login(byToken, http.StatusOK), login(byToken, http.StatusOK)
	otherWho, err := sessions.Lookup(t.Context(), other)
	if err != nil {
		t.Fatal(err)
	}
	// The admin token itself is not a bearer credential.
	set(token, byPassword(first), http.StatusUnauthorized)
	set(mine, byPassword("short"), http.StatusBadRequest)
	set(mine, byPassword(strings.Repeat("a", 129)), http.StatusBadRequest)
	set(mine, byPassword(first), http.StatusNoContent)
	status(`{"passwordSet":true,"recovery":false}`)
	if _, err := sessions.Lookup(t.Context(), other); err == nil {
		t.Fatal("the other session survived")
	}
	if !over(otherWho) {
		t.Fatal("the other session was not ended")
	}
	who, err := sessions.Lookup(t.Context(), mine)
	if err != nil || over(who) {
		t.Fatalf("own session %v", err)
	}
	var stored string
	if err := pool.QueryRow(t.Context(), `SELECT hash FROM admin_password`).Scan(&stored); err != nil ||
		!strings.HasPrefix(stored, "$argon2id$") || strings.Contains(stored, first) {
		t.Fatalf("stored hash %q, %v", stored, err)
	}

	login(byToken, http.StatusUnauthorized)
	login(byPassword("not the password"), http.StatusUnauthorized)
	session := login(byPassword(first), http.StatusOK)
	set(session, byPassword(second), http.StatusForbidden)
	set(session, `{"password":"`+second+`","currentPassword":"not the password"}`, http.StatusForbidden)
	set(session, `{"password":"`+second+`","currentPassword":"`+first+`"}`, http.StatusNoContent)
	set(mine, byPassword(first), http.StatusUnauthorized)
	login(byPassword(first), http.StatusUnauthorized)
	session = login(byPassword(second), http.StatusOK)

	sessions.Recovery = true
	status(`{"passwordSet":true,"recovery":true}`)
	// Recovery does not spare a password session the current password.
	set(session, byPassword(first), http.StatusForbidden)
	set(login(byToken, http.StatusOK), byPassword(first), http.StatusNoContent)
	login(byPassword(first), http.StatusOK)
}

func over(who auth.Identity) bool {
	select {
	case <-who.Ended:
		return true
	default:
		return false
	}
}

func TestLogoutEndsAdminSession(t *testing.T) {
	const token = "an-admin-token-of-some-length" //nolint:gosec // test value
	sessions := auth.NewSessions(&auth.Registry{}, token)
	res, err := sessions.Admin(t.Context(), restapi.AdminTokenRequest{AdminToken: token})
	if err != nil {
		t.Fatal(err)
	}
	who, err := sessions.Lookup(t.Context(), res.AccessToken)
	if err != nil || over(who) {
		t.Fatalf("new session: %v", err)
	}
	sessions.Logout(res.AccessToken)
	if !over(who) {
		t.Error("logout did not end the session")
	}
}

// memory is a password store without a database.
type memory struct{ hash string }

func (m *memory) AdminPasswordHash(context.Context) (string, error) { return m.hash, nil }

func (m *memory) SetAdminPasswordHash(_ context.Context, hash string) error {
	m.hash = hash
	return nil
}

func TestStrangersCannotLockOutTheAdmin(t *testing.T) {
	const token, password = "an-admin-token-of-some-length", "first password 1" //nolint:gosec // test values
	sessions := auth.NewSessions(&auth.Registry{}, token)
	store := &memory{}
	sessions.Passwords = store
	router := NewRouter(Deps{Log: slog.New(slog.DiscardHandler), Sessions: sessions})
	do := func(method, path, addr, bearer, body string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
		r.RemoteAddr = addr
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w
	}
	login := func(addr, body string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		return do(http.MethodPost, "/api/v1/auth/admin", addr, "", body, cookies...)
	}
	const put = "/api/v1/auth/admin/password"
	right := `{"password":"` + password + `"}`

	var res restapi.TokenResponse
	if err := json.Unmarshal(login("10.0.0.1:1", `{"adminToken":"`+token+`"}`).Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	// Requests without a session do not use up the password limit.
	for range 20 {
		if got := do(http.MethodPut, put, "10.0.0.2:1", "nothing", right).Code; got != http.StatusUnauthorized {
			t.Fatalf("anonymous password change = %d", got)
		}
	}
	set := do(http.MethodPut, put, "10.0.0.2:1", res.AccessToken, right)
	if set.Code != http.StatusNoContent || len(set.Result().Cookies()) != 1 {
		t.Fatalf("set = %d, %d cookies", set.Code, len(set.Result().Cookies()))
	}
	// A cheap hash of the same password, so that the attempts below are faster
	// than the limit refills.
	salt := []byte("sixteen byte salt")
	store.hash = fmt.Sprintf("$argon2id$v=%d$m=8,t=1,p=1$%s$%s", argon2.Version,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(argon2.IDKey([]byte(password), salt, 1, 8, 1, 32)))
	known := login("10.0.0.3:1", right)
	if known.Code != http.StatusOK || len(known.Result().Cookies()) != 1 {
		t.Fatalf("login = %d", known.Code)
	}
	device := known.Result().Cookies()[0]

	// Wrong passwords from many addresses, more than the total allows.
	limited := 0
	for i := range 40 {
		if login("10.2.0."+strconv.Itoa(i)+":1", `{"password":"wrong password!"}`).Code == http.StatusTooManyRequests {
			limited++
		}
	}
	if limited < 8 {
		t.Fatalf("limited %d of 40 addresses", limited)
	}
	if got := login("10.3.0.1:1", right).Code; got != http.StatusTooManyRequests {
		t.Errorf("unknown client during the attack = %d", got)
	}
	forged := &http.Cookie{Name: deviceCookie, Value: "nonce.mac"} //nolint:gosec // request cookie
	if got := login("10.3.0.1:1", right, forged).Code; got != http.StatusTooManyRequests {
		t.Errorf("forged cookie = %d", got)
	}
	if got := login("10.2.0.1:1", right, device).Code; got != http.StatusOK {
		t.Fatalf("known browser during the attack = %d", got)
	}
	// The cookie has a limit of its own.
	last := 0
	for range 6 {
		last = login("10.4.0.1:1", `{"password":"wrong password!"}`, device).Code
	}
	if last != http.StatusTooManyRequests {
		t.Errorf("guessing with a cookie = %d", last)
	}
}

func TestAdminLoginLimitedPerSource(t *testing.T) {
	router := NewRouter(Deps{Log: slog.New(slog.DiscardHandler), Sessions: auth.NewSessions(nil, "right")})
	try := func() int {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/auth/admin", strings.NewReader(`{}`))
		r.RemoteAddr = "10.1.0.1:1"
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w.Code
	}
	for range 5 {
		try()
	}
	if got := try(); got != http.StatusTooManyRequests {
		t.Fatalf("sixth attempt of one address = %d", got)
	}
}
