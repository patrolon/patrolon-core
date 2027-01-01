// Package auth pairs devices and agents and authenticates them. There are no
// users or passwords: identity is an Ed25519 key.
package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/patrolon/patrolon-protocol/clientmsg"
	"github.com/patrolon/patrolon-protocol/restapi"

	"github.com/patrolon/patrolon-core/src/internal/secrets"
	"github.com/patrolon/patrolon-core/src/internal/store"
)

// Kinds of pairing codes and identities.
const (
	KindDevice = "device"
	KindAgent  = "agent"
	KindAdmin  = "admin"
)

const (
	codeLength = 8
	codeTTL    = 5 * time.Minute
	maxName    = 100
	pushKeyUse = "push-key"
)

// ErrCode is returned for any unusable pairing code, without saying why.
var ErrCode = errors.New("invalid or expired pairing code")

// Registry owns paired identities, codes and API keys.
type Registry struct {
	DB         store.DB
	Box        *secrets.Box
	PublicURLs []string
}

func newCode() string {
	b := make([]byte, codeLength)
	_, _ = rand.Read(b)
	for i := range b {
		// The alphabet has 32 symbols, so the modulo is unbiased.
		b[i] = restapi.CodeAlphabet[int(b[i])%len(restapi.CodeAlphabet)]
	}
	return string(b)
}

// CreateCode issues a single use code. Device codes also carry the QR payload.
func (r *Registry) CreateCode(ctx context.Context, kind, actor string) (clientmsg.PairingCreated, error) {
	var out clientmsg.PairingCreated
	if kind != KindDevice && kind != KindAgent {
		return out, store.Invalid("kind must be device or agent")
	}
	out.Code = newCode()
	out.ExpiresAt = time.Now().Add(codeTTL).UTC()

	var sealed []byte
	if kind == KindDevice {
		key := make([]byte, 32)
		_, _ = rand.Read(key)
		sealed = r.Box.Seal(key, pushKeyUse)
		addresses := r.PublicURLs
		if addresses == nil {
			addresses = []string{}
		}
		qr, err := json.Marshal(clientmsg.PairingQR{
			V: 1, Addresses: addresses, Code: out.Code, PushKey: base64.StdEncoding.EncodeToString(key),
			CorePublicKey: r.corePublicKey(),
		})
		if err != nil {
			return out, err
		}
		out.QR = string(qr)
	}
	err := r.DB.QueryRow(ctx, `INSERT INTO pairing_codes (kind, code_hash, expires_at, push_key_enc)
		VALUES ($1, $2, $3, $4) RETURNING id::text`, kind, r.Box.HashCode(out.Code), out.ExpiresAt, sealed).Scan(&out.ID)
	if err != nil {
		return out, fmt.Errorf("create pairing code: %w", err)
	}
	return out, store.Audit(ctx, r.DB, actor, "pairing.create", out.ID)
}

func (r *Registry) corePublicKey() string {
	return base64.StdEncoding.EncodeToString(r.Box.IdentityKey())
}

const maxNonce = 128

// ProveCore signs a client nonce so that the client can check it still talks
// to the Core it paired with. An empty nonce yields no signature.
func (r *Registry) ProveCore(clientNonce string) (string, error) {
	if clientNonce == "" {
		return "", nil
	}
	if len(clientNonce) > maxNonce {
		return "", store.Invalid("clientNonce is too long")
	}
	return base64.StdEncoding.EncodeToString(r.Box.Sign([]byte(restapi.CorePrefix + clientNonce))), nil
}

// CancelCode invalidates an unused code.
func (r *Registry) CancelCode(ctx context.Context, id, actor string) error {
	if err := store.ParseID(id); err != nil {
		return err
	}
	tag, err := r.DB.Exec(ctx, `DELETE FROM pairing_codes WHERE id = $1 AND used_at IS NULL`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return store.Audit(ctx, r.DB, actor, "pairing.cancel", id)
}

func parsePublicKey(s string) (ed25519.PublicKey, error) {
	key, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, store.Invalid("publicKey must be a base64 Ed25519 key")
	}
	return key, nil
}

// Pair redeems a code. A wrong guess leaves the codes untouched; the caller
// bounds guessing with a FailureGuard.
func (r *Registry) Pair(ctx context.Context, req restapi.PairingRequest) (restapi.PairingResponse, error) {
	var out restapi.PairingResponse
	key, err := parsePublicKey(req.PublicKey)
	if err != nil {
		return out, err
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || utf8.RuneCountInString(name) > maxName {
		return out, store.Invalid("name must have 1 to %d characters", maxName)
	}
	kind := KindDevice
	switch req.Platform {
	case KindAgent:
		kind = KindAgent
	case "ios", "android":
	default:
		return out, store.Invalid("platform must be ios, android or agent")
	}
	code := strings.ToUpper(strings.TrimSpace(req.Code))

	tx, err := r.DB.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var codeID string
	var sealed []byte
	err = tx.QueryRow(ctx, `UPDATE pairing_codes SET used_at = now()
		WHERE code_hash = $1 AND kind = $2 AND used_at IS NULL AND expires_at > now()
		RETURNING id::text, push_key_enc`, r.Box.HashCode(code), kind).Scan(&codeID, &sealed)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, ErrCode
	}
	if err != nil {
		return out, err
	}

	if kind == KindAgent {
		err = tx.QueryRow(ctx, `INSERT INTO agents (public_key, kind) VALUES ($1, 'linux')
			ON CONFLICT (public_key) DO UPDATE SET public_key = excluded.public_key
			RETURNING id::text`, []byte(key)).Scan(&out.ID)
	} else {
		// Pairing the same phone again replaces its earlier record.
		err = tx.QueryRow(ctx, `INSERT INTO devices (name, platform, public_key, push_key_enc)
			VALUES ($1, $2, $3, $4)
			ON CONFLICT (public_key) DO UPDATE SET name = excluded.name, platform = excluded.platform,
				push_key_enc = excluded.push_key_enc, push_token = NULL, revoked_at = NULL
			RETURNING id::text`, name, req.Platform, []byte(key), sealed).Scan(&out.ID)
	}
	if err != nil {
		return out, err
	}
	if err := store.Audit(ctx, tx, out.ID, "pairing.use", codeID); err != nil {
		return out, err
	}
	if kind == KindDevice && req.NeedPushKey {
		push, err := r.Box.Open(sealed, pushKeyUse)
		if err != nil {
			return out, err
		}
		out.PushKey = base64.StdEncoding.EncodeToString(push)
	}
	out.CorePublicKey = r.corePublicKey()
	return out, tx.Commit(ctx)
}

// PushKey opens the stored push key of a device.
func (r *Registry) PushKey(sealed []byte) ([]byte, error) { return r.Box.Open(sealed, pushKeyUse) }

// Identity is an authenticated caller.
type Identity struct {
	ID       string
	Kind     string
	Name     string
	Platform string
	// Set for administrator sessions only.
	ViaToken bool // signed in with the admin token
	// Ended is closed on logout, expiry or a password change elsewhere.
	Ended <-chan struct{}
}

// PublicKey returns the identity and key of a device or agent that is not
// revoked.
func (r *Registry) PublicKey(ctx context.Context, id string) (Identity, ed25519.PublicKey, error) {
	out := Identity{ID: id}
	if err := store.ParseID(id); err != nil {
		return out, nil, store.ErrNotFound
	}
	var key []byte
	err := r.DB.QueryRow(ctx, `SELECT 'device', name, platform, public_key FROM devices WHERE id = $1 AND revoked_at IS NULL
		UNION ALL
		SELECT 'agent', coalesce(h.name, ''), coalesce(h.os, ''), a.public_key FROM agents a
		LEFT JOIN hosts h ON h.agent_id = a.id WHERE a.id = $1`, id).Scan(&out.Kind, &out.Name, &out.Platform, &key)
	if errors.Is(err, pgx.ErrNoRows) {
		err = store.ErrNotFound
	}
	return out, key, err
}

// Gone returns those of ids that are revoked or removed.
func (r *Registry) Gone(ctx context.Context, ids []string) ([]string, error) {
	rows, err := r.DB.Query(ctx, `SELECT x FROM unnest($1::text[]) x
		WHERE NOT EXISTS (SELECT 1 FROM devices WHERE id = x::uuid AND revoked_at IS NULL)
		AND NOT EXISTS (SELECT 1 FROM agents WHERE id = x::uuid)`, ids)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// Devices lists devices that are not revoked.
func (r *Registry) Devices(ctx context.Context) ([]clientmsg.Device, error) {
	rows, err := r.DB.Query(ctx, `SELECT id::text, name, platform, created_at, last_seen_at
		FROM devices WHERE revoked_at IS NULL ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (d clientmsg.Device, err error) {
		err = row.Scan(&d.ID, &d.Name, &d.Platform, &d.CreatedAt, &d.LastSeen)
		return d, err
	})
}

// RevokeDevice bars a device and erases its push token and key.
func (r *Registry) RevokeDevice(ctx context.Context, id, actor string) error {
	if err := store.ParseID(id); err != nil {
		return err
	}
	tag, err := r.DB.Exec(ctx, `UPDATE devices SET revoked_at = now(), push_token = NULL, push_key_enc = NULL
		WHERE id = $1 AND revoked_at IS NULL`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return store.Audit(ctx, r.DB, actor, "devices.revoke", id)
}

// Agents lists enrolled agents.
func (r *Registry) Agents(ctx context.Context) ([]clientmsg.Agent, error) {
	// hosts_agent_idx is unique, so the join yields one row per agent.
	rows, err := r.DB.Query(ctx, `SELECT a.id::text, coalesce(h.name, ''), coalesce(h.os, ''), a.version, a.last_seen_at
		FROM agents a LEFT JOIN hosts h ON h.agent_id = a.id ORDER BY a.created_at`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (a clientmsg.Agent, err error) {
		err = row.Scan(&a.ID, &a.Name, &a.OS, &a.Version, &a.LastSeen)
		return a, err
	})
}

// RemoveAgent deletes an agent with its host, resources and history.
func (r *Registry) RemoveAgent(ctx context.Context, id, actor string) error {
	if err := store.ParseID(id); err != nil {
		return err
	}
	tag, err := r.DB.Exec(ctx, `DELETE FROM agents WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return store.Audit(ctx, r.DB, actor, "agents.remove", id)
}

const apiKeyPrefix = "ptk_"

func hashAPIKey(key string) []byte {
	sum := sha256.Sum256([]byte(key))
	return sum[:]
}

// CreateAPIKey returns a new ingest key. Only its hash is stored.
func (r *Registry) CreateAPIKey(ctx context.Context, name, actor string) (clientmsg.APIKey, error) {
	out := clientmsg.APIKey{Name: strings.TrimSpace(name)}
	if out.Name == "" || utf8.RuneCountInString(out.Name) > maxName {
		return out, store.Invalid("name must have 1 to %d characters", maxName)
	}
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	out.Key = apiKeyPrefix + base64.RawURLEncoding.EncodeToString(b)
	err := r.DB.QueryRow(ctx, `INSERT INTO api_keys (name, key_hash, scope) VALUES ($1, $2, 'ingest')
		RETURNING id::text, created_at`, out.Name, hashAPIKey(out.Key)).Scan(&out.ID, &out.CreatedAt)
	if err != nil {
		return out, err
	}
	return out, store.Audit(ctx, r.DB, actor, "apikeys.create", out.ID)
}

// APIKeys lists keys that are not revoked.
func (r *Registry) APIKeys(ctx context.Context) ([]clientmsg.APIKey, error) {
	rows, err := r.DB.Query(ctx, `SELECT id::text, name, created_at, last_used_at
		FROM api_keys WHERE revoked_at IS NULL ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (k clientmsg.APIKey, err error) {
		err = row.Scan(&k.ID, &k.Name, &k.CreatedAt, &k.LastUsedAt)
		return k, err
	})
}

// RevokeAPIKey disables a key.
func (r *Registry) RevokeAPIKey(ctx context.Context, id, actor string) error {
	if err := store.ParseID(id); err != nil {
		return err
	}
	tag, err := r.DB.Exec(ctx, `UPDATE api_keys SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return store.Audit(ctx, r.DB, actor, "apikeys.revoke", id)
}

// UseAPIKey returns the id of a live key and records its use.
func (r *Registry) UseAPIKey(ctx context.Context, key string) (string, error) {
	var id string
	err := r.DB.QueryRow(ctx, `UPDATE api_keys SET last_used_at = now()
		WHERE key_hash = $1 AND revoked_at IS NULL RETURNING id::text`, hashAPIKey(key)).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		err = store.ErrNotFound
	}
	return id, err
}
