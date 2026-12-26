package auth

import (
	"context"
	"crypto/sha256"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/patrolon/patrolon-protocol/restapi"
)

func TestLimiter(t *testing.T) {
	now := time.Unix(0, 0)
	l := NewLimiter(2, time.Second)
	l.now = func() time.Time { return now }
	for i, want := range []bool{true, true, false} {
		if got := l.Allow("a"); got != want {
			t.Fatalf("call %d = %v", i, got)
		}
	}
	if !l.Allow("b") {
		t.Error("keys must not share a bucket")
	}
	now = now.Add(time.Second)
	if !l.Allow("a") || l.Allow("a") {
		t.Error("expected exactly one refill")
	}
}

func TestAdminTokenExpires(t *testing.T) {
	s := NewSessions(nil, "right")
	now := time.Unix(0, 0)
	s.now = func() time.Time { return now }
	if _, err := s.Admin(t.Context(), restapi.AdminTokenRequest{AdminToken: "wrong"}); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("wrong token: %v", err)
	}
	res, err := s.Admin(t.Context(), restapi.AdminTokenRequest{AdminToken: "right"})
	if err != nil {
		t.Fatal(err)
	}
	if id, err := s.Lookup(t.Context(), res.AccessToken); err != nil || id.Kind != KindAdmin {
		t.Fatalf("Lookup = %+v, %v", id, err)
	}
	now = now.Add(TokenTTL + time.Second)
	if _, err := s.Lookup(t.Context(), res.AccessToken); !errors.Is(err, ErrUnauthorized) {
		t.Errorf("expired token: %v", err)
	}
	if _, err := NewSessions(nil, "").Admin(t.Context(), restapi.AdminTokenRequest{}); !errors.Is(err, ErrUnauthorized) {
		t.Errorf("unset admin token must disable admin: %v", err)
	}
}

func TestAdminSessionEndsWhenItExpires(t *testing.T) {
	s := NewSessions(nil, "right")
	s.ttl = 20 * time.Millisecond
	res, err := s.Admin(t.Context(), restapi.AdminTokenRequest{AdminToken: "right"})
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	ended := s.tokens[sha256.Sum256([]byte(res.AccessToken))].ended
	s.mu.Unlock()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the session did not end")
	}
}

func TestNewCode(t *testing.T) {
	code := newCode()
	if len(code) != 8 || strings.Trim(code, restapi.CodeAlphabet) != "" {
		t.Errorf("code %q", code)
	}
}

func TestFailureGuard(t *testing.T) {
	now := time.Unix(0, 0)
	g := NewFailureGuard(5, 8, time.Minute)
	g.now = func() time.Time { return now }
	for i := range 5 {
		if !g.Allow("attacker") {
			t.Fatalf("attempt %d refused", i)
		}
	}
	if g.Allow("attacker") {
		t.Fatal("sixth failure allowed")
	}
	if !g.Allow("phone") {
		t.Fatal("another source is blocked by the attacker")
	}
	g.Succeeded("phone")
	for range 3 {
		g.Allow("other")
	}
	if g.Allow("fresh") {
		t.Error("global ceiling ignored")
	}
	now = now.Add(time.Minute)
	if !g.Allow("attacker") {
		t.Error("window did not reset")
	}
}

func TestSourceKey(t *testing.T) {
	tests := map[string]string{
		"192.0.2.1":        "192.0.2.1",
		"2001:db8:1:2::1":  "2001:db8:1:2::/64",
		"2001:db8:1:2::ff": "2001:db8:1:2::/64",
		"not-an-address":   "not-an-address",
	}
	for in, want := range tests {
		if got := SourceKey(in); got != want {
			t.Errorf("SourceKey(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestChallengeQuota(t *testing.T) {
	now := time.Unix(0, 0)
	s := NewSessions(&Registry{}, "")
	s.now = func() time.Time { return now }
	issue := func(source string) string {
		t.Helper()
		now = now.Add(time.Millisecond)
		c, err := s.Challenge("id", source)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	other := issue("other")
	first, second := issue("flood"), issue("flood")
	for range maxChallengesPerSource - 1 {
		issue("flood")
	}
	held := func(c string) bool { _, ok := s.challenges[c]; return ok }
	if held(first) || !held(second) || !held(other) || len(s.challenges) != maxChallengesPerSource+1 {
		t.Errorf("source quota: %d held", len(s.challenges))
	}
	// A full pool still serves a new source.
	for i := len(s.challenges); i < maxChallenges; i++ {
		s.challenges[strconv.Itoa(i)] = entry{source: "x" + strconv.Itoa(i), expires: now.Add(challengeTTL)}
	}
	if fresh := issue("new"); !held(fresh) || held(other) || len(s.challenges) != maxChallenges {
		t.Errorf("full pool: %d held", len(s.challenges))
	}
}

func TestLimiterWait(t *testing.T) {
	l := NewLimiter(1, 20*time.Millisecond)
	start := time.Now()
	for range 3 {
		if !l.Wait(t.Context(), "a") {
			t.Fatal("gave up")
		}
	}
	if spent := time.Since(start); spent < 40*time.Millisecond {
		t.Errorf("three calls took %s", spent)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if l.Wait(ctx, "a") {
		t.Error("ignored the cancelled context")
	}
}
