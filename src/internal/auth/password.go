package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"

	"github.com/jackc/pgx/v5"
)

// Limits of the administrator password, in characters.
const (
	MinPasswordLength = 12
	MaxPasswordLength = 128
)

// argon2id cost. With maxHashing at once, hashing holds at most 128 MiB.
const (
	argonTime    = 2
	argonMemory  = 64 * 1024 // KiB
	argonThreads = 1
	argonKeyLen  = 32
	maxHashing   = 2
)

var (
	// ErrPasswordLength rejects a new password that is too short or too long.
	ErrPasswordLength = fmt.Errorf("password must have %d to %d characters", MinPasswordLength, MaxPasswordLength)
	// ErrCurrentPassword rejects a change without the right current password.
	ErrCurrentPassword = errors.New("current password is wrong")

	hashSlots = make(chan struct{}, maxHashing)
)

// PasswordStore keeps the hash of the administrator password.
type PasswordStore interface {
	// AdminPasswordHash returns "" when no password is set.
	AdminPasswordHash(ctx context.Context) (string, error)
	SetAdminPasswordHash(ctx context.Context, hash string) error
}

// AdminPasswordHash implements PasswordStore.
func (r *Registry) AdminPasswordHash(ctx context.Context) (string, error) {
	var hash string
	err := r.DB.QueryRow(ctx, `SELECT hash FROM admin_password`).Scan(&hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return hash, err
}

// SetAdminPasswordHash implements PasswordStore.
func (r *Registry) SetAdminPasswordHash(ctx context.Context, hash string) error {
	_, err := r.DB.Exec(ctx, `INSERT INTO admin_password (hash) VALUES ($1)
		ON CONFLICT (id) DO UPDATE SET hash = excluded.hash, updated_at = now()`, hash)
	return err
}

// derive runs argon2id once a slot is free.
func derive(ctx context.Context, password string, salt []byte, time, memory uint32, threads uint8, length uint32) ([]byte, error) {
	select {
	case hashSlots <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-hashSlots }()
	return argon2.IDKey([]byte(password), salt, time, memory, threads, length), nil
}

func validPassword(p string) bool {
	n := utf8.RuneCountInString(p)
	return n >= MinPasswordLength && n <= MaxPasswordLength
}

// hashPassword returns the hash in the PHC string format.
func hashPassword(ctx context.Context, password string) (string, error) {
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	key, err := derive(ctx, password, salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	if err != nil {
		return "", err
	}
	b64 := base64.RawStdEncoding.EncodeToString
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonTime, argonThreads, b64(salt), b64(key)), nil
}

// checkPassword compares a password with a stored hash.
func checkPassword(ctx context.Context, password, hash string) (bool, error) {
	// No accepted password is longer, so there is nothing to hash.
	if len(password) > MaxPasswordLength*utf8.UTFMax {
		return false, nil
	}
	var version int
	var memory, time uint32
	var threads uint8
	parts := strings.Split(hash, "$")
	malformed := errors.New("malformed password hash")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, malformed
	}
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false, malformed
	}
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &time, &threads); err != nil || time == 0 || threads == 0 {
		return false, malformed
	}
	salt, saltErr := base64.RawStdEncoding.DecodeString(parts[4])
	want, keyErr := base64.RawStdEncoding.DecodeString(parts[5])
	if saltErr != nil || keyErr != nil || len(want) != argonKeyLen {
		return false, malformed
	}
	got, err := derive(ctx, password, salt, time, memory, threads, argonKeyLen)
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}
