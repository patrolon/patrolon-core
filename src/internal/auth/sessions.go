package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"maps"
	"strings"
	"sync"
	"time"

	"github.com/patrolon/patrolon-protocol/restapi"

	"github.com/patrolon/patrolon-core/src/internal/store"
)

const (
	challengeTTL = time.Minute
	// TokenTTL is the life of an access token.
	TokenTTL      = 15 * time.Minute
	maxChallenges = 10_000
	// maxChallengesPerSource leaves room for the devices behind one address.
	maxChallengesPerSource = 32
)

// ErrUnauthorized is returned for every failed authentication.
var ErrUnauthorized = errors.New("unauthorized")

type entry struct {
	identity Identity
	expires  time.Time
	source   string // who asked for a challenge

	// Set for administrator tokens only: what ends their connections.
	ended chan struct{}
	timer *time.Timer
}

// Sessions keeps challenges and access tokens in memory; a restart only makes
// clients authenticate again.
type Sessions struct {
	registry   *Registry
	adminToken string
	now        func() time.Time
	ttl        time.Duration

	// Passwords holds the administrator password; nil means none can be set.
	Passwords PasswordStore
	// Recovery accepts the admin token although a password is set.
	Recovery bool
	// changing serialises password changes.
	changing sync.Mutex

	mu         sync.Mutex
	challenges map[string]entry   // challenge -> requested id
	tokens     map[[32]byte]entry // token hash -> caller
	epoch      uint64             // counts password changes
}

// NewSessions builds the session store. An empty adminToken disables the admin.
func NewSessions(registry *Registry, adminToken string) *Sessions {
	return &Sessions{
		registry: registry, adminToken: adminToken, now: time.Now, ttl: TokenTTL,
		challenges: map[string]entry{}, tokens: map[[32]byte]entry{},
	}
}

func random() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (s *Sessions) sweep() {
	now := s.now()
	expired := func(_ string, e entry) bool { return now.After(e.expires) }
	maps.DeleteFunc(s.challenges, expired)
	for key, e := range s.tokens {
		if now.After(e.expires) {
			s.end(key)
		}
	}
}

// end forgets an access token and closes what hangs on it. s.mu is held.
func (s *Sessions) end(key [32]byte) {
	e, ok := s.tokens[key]
	if !ok {
		return
	}
	if e.ended != nil {
		e.timer.Stop()
		close(e.ended)
	}
	delete(s.tokens, key)
}

// Challenge issues a nonce for id. Unknown ids get one too, so that the answer
// does not reveal which ids exist. A source holds a bounded number of them;
// when it, or the whole pool, is full the oldest one makes room.
func (s *Sessions) Challenge(id, source string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweep()
	if len(id) > 64 {
		return "", ErrUnauthorized
	}
	// Every challenge lives equally long, so the first to expire is the oldest.
	var oldest, ownOldest string
	own := 0
	for c, e := range s.challenges {
		if oldest == "" || e.expires.Before(s.challenges[oldest].expires) {
			oldest = c
		}
		if e.source != source {
			continue
		}
		own++
		if ownOldest == "" || e.expires.Before(s.challenges[ownOldest].expires) {
			ownOldest = c
		}
	}
	switch {
	case own >= maxChallengesPerSource:
		delete(s.challenges, ownOldest)
	case len(s.challenges) >= maxChallenges:
		delete(s.challenges, oldest)
	}
	c := random()
	s.challenges[c] = entry{identity: Identity{ID: id}, source: source, expires: s.now().Add(challengeTTL)}
	return c, nil
}

func (s *Sessions) issue(id Identity) restapi.TokenResponse {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.issueLocked(id)
}

func (s *Sessions) issueLocked(id Identity) restapi.TokenResponse {
	token := random()
	expires := s.now().Add(s.ttl).UTC()
	s.sweep()
	key := sha256.Sum256([]byte(token))
	e := entry{identity: id, expires: expires}
	if id.Kind == KindAdmin {
		e.ended = make(chan struct{})
		e.identity.Ended = e.ended
		e.timer = time.AfterFunc(s.ttl, func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.end(key)
		})
	}
	s.tokens[key] = e
	return restapi.TokenResponse{AccessToken: token, ExpiresAt: expires}
}

// Token exchanges a signed challenge for an access token.
func (s *Sessions) Token(ctx context.Context, req restapi.TokenRequest) (restapi.TokenResponse, error) {
	s.mu.Lock()
	c, ok := s.challenges[req.Challenge]
	delete(s.challenges, req.Challenge) // single use
	s.mu.Unlock()
	if !ok || c.identity.ID != req.ID || s.now().After(c.expires) {
		return restapi.TokenResponse{}, ErrUnauthorized
	}
	identity, key, err := s.registry.PublicKey(ctx, req.ID)
	if errors.Is(err, store.ErrNotFound) {
		return restapi.TokenResponse{}, ErrUnauthorized
	}
	if err != nil {
		return restapi.TokenResponse{}, err
	}
	sig, err := base64.StdEncoding.DecodeString(req.Signature)
	if err != nil || !ed25519.Verify(key, []byte(restapi.ChallengePrefix+req.Challenge), sig) {
		return restapi.TokenResponse{}, ErrUnauthorized
	}
	return s.issue(identity), nil
}

// AdminStatus is what a client may know before signing in.
func (s *Sessions) AdminStatus(ctx context.Context) (restapi.AdminStatus, error) {
	hash, err := s.adminHash(ctx)
	return restapi.AdminStatus{PasswordSet: hash != "", Recovery: s.Recovery}, err
}

func (s *Sessions) adminHash(ctx context.Context) (string, error) {
	if s.Passwords == nil {
		return "", nil
	}
	return s.Passwords.AdminPasswordHash(ctx)
}

// Guesses names the secret a sign in request would test, "" when the request
// can only fail without testing one.
func (s *Sessions) Guesses(ctx context.Context, req restapi.AdminTokenRequest) (string, error) {
	hash, err := s.adminHash(ctx)
	switch {
	case err != nil:
		return "", err
	case req.Password != "" && hash != "":
		return "password", nil
	case req.Password == "" && req.AdminToken != "" && s.adminToken != "" && (hash == "" || s.Recovery):
		return "token", nil
	}
	return "", nil
}

// Admin signs the administrator in with the password, or with the admin token
// while no password is set or recovery is on.
func (s *Sessions) Admin(ctx context.Context, req restapi.AdminTokenRequest) (restapi.TokenResponse, error) {
	// A password change after this point voids the attempt.
	s.mu.Lock()
	epoch := s.epoch
	s.mu.Unlock()
	hash, err := s.adminHash(ctx)
	if err != nil {
		return restapi.TokenResponse{}, err
	}
	viaToken := req.Password == ""
	var ok bool
	if viaToken {
		got, want := sha256.Sum256([]byte(req.AdminToken)), sha256.Sum256([]byte(s.adminToken))
		ok = subtle.ConstantTimeCompare(got[:], want[:]) == 1 &&
			s.adminToken != "" && (hash == "" || s.Recovery)
	} else if hash != "" {
		if ok, err = checkPassword(ctx, req.Password, hash); err != nil {
			return restapi.TokenResponse{}, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !ok || s.epoch != epoch {
		return restapi.TokenResponse{}, ErrUnauthorized
	}
	return s.issueLocked(Identity{ID: KindAdmin, Kind: KindAdmin, Name: KindAdmin, ViaToken: viaToken}), nil
}

// SetAdminPassword sets or changes the password on behalf of the admin session
// of accessToken. Every other admin session ends. The current password is
// needed unless none is set, or recovery is on and the session used the token.
func (s *Sessions) SetAdminPassword(ctx context.Context, accessToken string, req restapi.AdminPasswordRequest) error {
	s.changing.Lock()
	defer s.changing.Unlock()
	// Looked up under the lock: an earlier change ends this session.
	who, err := s.Lookup(ctx, accessToken)
	if err != nil {
		return err
	}
	if who.Kind != KindAdmin || s.Passwords == nil {
		return ErrUnauthorized
	}
	if !validPassword(req.Password) {
		return ErrPasswordLength
	}
	hash, err := s.adminHash(ctx)
	if err != nil {
		return err
	}
	if hash != "" && (!s.Recovery || !who.ViaToken) {
		ok, err := checkPassword(ctx, req.CurrentPassword, hash)
		if err != nil {
			return err
		}
		if !ok {
			return ErrCurrentPassword
		}
	}
	next, err := hashPassword(ctx, req.Password)
	if err != nil {
		return err
	}
	if err := s.Passwords.SetAdminPasswordHash(ctx, next); err != nil {
		return err
	}
	keep := sha256.Sum256([]byte(accessToken))
	s.mu.Lock()
	s.epoch++
	for key, e := range s.tokens {
		if e.identity.Kind == KindAdmin && key != keep {
			s.end(key)
		}
	}
	s.mu.Unlock()
	return nil
}

// DeviceCookie returns a value that tells a browser which has signed in from
// the others, or "" while no password is set. A password change voids it.
func (s *Sessions) DeviceCookie(ctx context.Context) (string, error) {
	hash, err := s.adminHash(ctx)
	if err != nil || hash == "" {
		return "", err
	}
	nonce := random()
	return nonce + "." + deviceMAC(hash, nonce), nil
}

// KnownDevice reports the identifier of a valid device cookie.
func (s *Sessions) KnownDevice(ctx context.Context, cookie string) (string, bool) {
	nonce, mac, ok := strings.Cut(cookie, ".")
	if !ok {
		return "", false
	}
	hash, err := s.adminHash(ctx)
	if err != nil || hash == "" || !hmac.Equal([]byte(mac), []byte(deviceMAC(hash, nonce))) {
		return "", false
	}
	return nonce, true
}

func deviceMAC(hash, nonce string) string {
	m := hmac.New(sha256.New, []byte(hash))
	m.Write([]byte("patrolon-admin-device:" + nonce))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// Logout forgets an access token.
func (s *Sessions) Logout(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.end(sha256.Sum256([]byte(token)))
}

// Lookup resolves an access token. Revocation is checked against the database.
func (s *Sessions) Lookup(ctx context.Context, token string) (Identity, error) {
	s.mu.Lock()
	e, ok := s.tokens[sha256.Sum256([]byte(token))]
	s.mu.Unlock()
	if !ok || s.now().After(e.expires) {
		return Identity{}, ErrUnauthorized
	}
	if e.identity.Kind == KindAdmin {
		return e.identity, nil
	}
	identity, _, err := s.registry.PublicKey(ctx, e.identity.ID)
	if errors.Is(err, store.ErrNotFound) {
		err = ErrUnauthorized
	}
	return identity, err
}
