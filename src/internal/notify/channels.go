// Package notify delivers incident notifications through the outbox to ntfy,
// webhook, Telegram and Native Push.
package notify

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/patrolon/patrolon-protocol/clientmsg"
	"github.com/patrolon/patrolon-protocol/relayapi"

	"github.com/patrolon/patrolon-core/src/internal/secrets"
	"github.com/patrolon/patrolon-core/src/internal/store"
)

// Channel types.
const (
	ChannelNtfy     = "ntfy"
	ChannelWebhook  = "webhook"
	ChannelTelegram = "telegram"
	ChannelNative   = "native"
)

// DefaultRelayURL is used when neither the native channel nor the Core
// settings name one.
const DefaultRelayURL = "https://relay.patrolon.dev"

// masked stands for a stored secret in replies and keeps it on writes.
const masked = "set"

const settingsUse = "channel:"

type channelSpec struct {
	writable []string
	secret   []string
}

var specs = map[string]channelSpec{
	ChannelNtfy:     {writable: []string{"url", "topic", "token"}, secret: []string{"token"}},
	ChannelWebhook:  {writable: []string{"url", "secret"}, secret: []string{"secret"}},
	ChannelTelegram: {writable: []string{"botToken", "chatId"}, secret: []string{"botToken"}},
	// instanceId and privateKey are written by relay registration only.
	ChannelNative: {writable: []string{"relayUrl", "invite"}, secret: []string{"invite"}},
}

var botTokenPattern = regexp.MustCompile(`^[0-9]+:[A-Za-z0-9_-]+$`)

// Service manages channels and sends notifications.
type Service struct {
	DB           store.DB
	Box          *secrets.Box
	HTTP         *http.Client
	TelegramBase string
	// RelayURL is used when the native channel names none; empty means
	// DefaultRelayURL.
	RelayURL string
}

// New builds a Service with an HTTP client that does not follow redirects.
func New(db store.DB, box *secrets.Box) *Service {
	return &Service{
		DB: db, Box: box, TelegramBase: "https://api.telegram.org",
		HTTP: &http.Client{
			Timeout:       10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

type stored struct {
	enabled  bool
	settings map[string]string
}

func (s *Service) load(ctx context.Context, kind string) (stored, error) {
	out := stored{settings: map[string]string{}}
	var sealed []byte
	err := s.DB.QueryRow(ctx, `SELECT enabled, settings_enc FROM notification_channels WHERE kind = $1`, kind).
		Scan(&out.enabled, &sealed)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	plain, err := s.Box.Open(sealed, settingsUse+kind)
	if err != nil {
		return out, err
	}
	return out, json.Unmarshal(plain, &out.settings)
}

// List returns every channel with its secrets masked.
func (s *Service) List(ctx context.Context) ([]clientmsg.Channel, error) {
	out := make([]clientmsg.Channel, 0, len(specs))
	for _, kind := range slices.Sorted(maps.Keys(specs)) {
		c, err := s.load(ctx, kind)
		if err != nil {
			return nil, err
		}
		delete(c.settings, "privateKey")
		for _, key := range specs[kind].secret {
			if c.settings[key] != "" {
				c.settings[key] = masked
			}
		}
		out = append(out, clientmsg.Channel{Type: kind, Enabled: c.enabled, Settings: c.settings})
	}
	return out, nil
}

// PushAvailable reports whether Native Push is enabled and registered with a relay.
func (s *Service) PushAvailable(ctx context.Context) (bool, error) {
	c, err := s.load(ctx, ChannelNative)
	if err != nil {
		return false, err
	}
	return c.enabled && c.settings["instanceId"] != "", nil
}

// Set merges settings into one channel: missing keys are kept, empty values
// remove. Enabling Native Push registers this installation with the relay when
// it is not registered yet.
func (s *Service) Set(ctx context.Context, in clientmsg.Channel, actor string) error {
	spec, ok := specs[in.Type]
	if !ok {
		return store.Invalid("unknown channel type")
	}
	current, err := s.load(ctx, in.Type)
	if err != nil {
		return err
	}
	next := maps.Clone(current.settings)
	for key, value := range in.Settings {
		value = strings.TrimSpace(value)
		switch {
		case key == "instanceId" || key == "privateKey":
			continue // read only
		case !slices.Contains(spec.writable, key):
			return store.Invalid("unknown setting %q", key)
		case value == masked && slices.Contains(spec.secret, key):
			continue
		case value == "":
			delete(next, key)
		case len(value) > 2048:
			return store.Invalid("setting %q is too long", key)
		default:
			next[key] = value
		}
	}
	// A stored secret is not sent to an address it was not entered for.
	fresh := func(key string) bool {
		v := strings.TrimSpace(in.Settings[key])
		return v != "" && v != masked
	}
	if in.Type == ChannelNtfy && next["url"] != current.settings["url"] && !fresh("token") {
		delete(next, "token")
	}
	if in.Type == ChannelNative {
		if next["relayUrl"] == "" {
			next["relayUrl"] = cmp.Or(s.RelayURL, DefaultRelayURL)
		}
		if next["relayUrl"] != current.settings["relayUrl"] {
			if !fresh("invite") {
				delete(next, "invite")
			}
			delete(next, "instanceId")
			delete(next, "privateKey")
		}
		// A new invite registers again, replacing the old installation key.
		if next["invite"] != "" || (in.Enabled && next["instanceId"] == "") {
			if err := s.register(ctx, next); err != nil {
				return err
			}
		}
	}
	if in.Enabled {
		if err := validate(in.Type, next); err != nil {
			return err
		}
	}

	plain, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if _, err := s.DB.Exec(ctx, `INSERT INTO notification_channels (kind, settings_enc, enabled) VALUES ($1, $2, $3)
		ON CONFLICT (kind) DO UPDATE SET settings_enc = excluded.settings_enc, enabled = excluded.enabled`,
		in.Type, s.Box.Seal(plain, settingsUse+in.Type), in.Enabled); err != nil {
		return err
	}
	// Waiting messages are retried with the new settings right away.
	if _, err := s.DB.Exec(ctx, `UPDATE outbox SET next_attempt_at = now()
		WHERE topic = $1 AND delivered_at IS NULL AND failed_at IS NULL`, in.Type); err != nil {
		return err
	}
	return store.Audit(ctx, s.DB, actor, "channels.set", in.Type)
}

// ValidURL accepts an http(s) url with a host and without credentials.
func ValidURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && u.User == nil
}

func validate(kind string, set map[string]string) error {
	switch kind {
	case ChannelNtfy:
		if !ValidURL(set["url"]) || set["topic"] == "" {
			return store.Invalid("ntfy needs an http(s) url and a topic")
		}
	case ChannelWebhook:
		if !ValidURL(set["url"]) {
			return store.Invalid("webhook needs an http(s) url")
		}
	case ChannelTelegram:
		if !botTokenPattern.MatchString(set["botToken"]) || set["chatId"] == "" {
			return store.Invalid("telegram needs a botToken and a chatId")
		}
	case ChannelNative:
		if set["instanceId"] == "" {
			return store.Invalid("native push is not registered with a relay")
		}
	}
	return nil
}

// register creates the installation key and announces it to the relay. The
// private key never leaves Core.
func (s *Service) register(ctx context.Context, set map[string]string) error {
	if !ValidURL(set["relayUrl"]) {
		return store.Invalid("relayUrl must be an http(s) url")
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	body, err := json.Marshal(relayapi.RegisterRequest{
		Invite: set["invite"], PublicKey: base64.StdEncoding.EncodeToString(public),
	})
	if err != nil {
		return err
	}
	var res relayapi.RegisterResponse
	if err := s.post(ctx, relayEndpoint(set["relayUrl"], "/v1/instances"), body, nil, &res); err != nil {
		return store.Invalid("relay registration failed: %v", err)
	}
	if res.InstanceID == "" {
		return store.Invalid("relay registration returned no instance id")
	}
	set["instanceId"] = res.InstanceID
	set["privateKey"] = base64.StdEncoding.EncodeToString(private)
	delete(set, "invite") // single use
	return nil
}

func relayEndpoint(base, path string) string { return strings.TrimRight(base, "/") + path }

// RegisterRelay is the command line form of enabling Native Push.
func (s *Service) RegisterRelay(ctx context.Context, relayURL, invite string) error {
	set := map[string]string{"invite": invite}
	if relayURL != "" {
		set["relayUrl"] = relayURL
	}
	return s.Set(ctx, clientmsg.Channel{Type: ChannelNative, Enabled: true, Settings: set}, "cli")
}

// Test sends a test notification right away.
func (s *Service) Test(ctx context.Context, kind string) error {
	if _, ok := specs[kind]; !ok {
		return store.Invalid("unknown channel type")
	}
	c, err := s.load(ctx, kind)
	if err != nil {
		return err
	}
	if err := validate(kind, c.settings); err != nil {
		return err
	}
	n := relayapi.Notification{
		NotificationID: newID(), SentAt: time.Now().UTC(),
		Title: "Patrolon test", Body: "Notifications from this channel work.", Severity: "info",
	}
	if kind != ChannelNative {
		if err := s.send(ctx, kind, c.settings, n); err != nil {
			return store.Invalid("test failed: %v", err)
		}
		return nil
	}
	rows, err := s.DB.Query(ctx, `SELECT id::text FROM devices WHERE revoked_at IS NULL AND push_token IS NOT NULL`)
	if err != nil {
		return err
	}
	devices, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	if len(devices) == 0 {
		return store.Invalid("no device has registered for push")
	}
	for _, id := range devices {
		if _, err := s.push(ctx, c.settings, id, n); err != nil {
			return store.Invalid("test failed: %v", err)
		}
	}
	return nil
}
