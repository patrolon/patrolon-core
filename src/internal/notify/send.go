package notify

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/patrolon/patrolon-protocol/relayapi"
)

// HeaderWebhookSignature carries "sha256=<hex HMAC of the body>".
const HeaderWebhookSignature = "X-Patrolon-Signature"

func newID() string { return uuid.NewString() }

// statusError is a non 2xx answer. The relay names the reason and, when
// limiting, how long to wait.
type statusError struct {
	status     int
	reason     string
	retryAfter time.Duration
}

func (e *statusError) Error() string {
	msg := "server answered " + strconv.Itoa(e.status)
	if e.reason != "" {
		msg += " (" + e.reason + ")"
	}
	return msg
}

var reasonPattern = regexp.MustCompile(`^[a-z_]{1,64}$`)

func newStatusError(res *http.Response) error {
	e := &statusError{status: res.StatusCode}
	var body struct {
		Error string `json:"error"`
	}
	// Only a short code is kept, never free text from the other side.
	if json.NewDecoder(io.LimitReader(res.Body, 1<<12)).Decode(&body) == nil && reasonPattern.MatchString(body.Error) {
		e.reason = body.Error
	}
	if seconds, err := strconv.Atoi(res.Header.Get("Retry-After")); err == nil && seconds > 0 {
		e.retryAfter = time.Duration(min(seconds, 3600)) * time.Second
	}
	return e
}

// post sends a JSON body. Errors never contain the URL, which may hold a token.
func (s *Service) post(ctx context.Context, target string, body []byte, header http.Header, reply any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid url")
	}
	if header != nil {
		req.Header = header
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := s.HTTP.Do(req) //nolint:gosec // destinations are configured by the administrator
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return fmt.Errorf("request: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return newStatusError(res)
	}
	if reply != nil {
		if err := json.NewDecoder(io.LimitReader(res.Body, 1<<16)).Decode(reply); err != nil {
			return errors.New("invalid response")
		}
	}
	return nil
}

// send delivers to a server wide channel.
func (s *Service) send(ctx context.Context, kind string, set map[string]string, n relayapi.Notification) error {
	switch kind {
	case ChannelNtfy:
		priority := 3
		switch n.Severity {
		case "critical":
			priority = 5
		case "warning":
			priority = 4
		}
		body, err := json.Marshal(map[string]any{
			"topic": set["topic"], "title": n.Title, "message": n.Body, "priority": priority,
		})
		if err != nil {
			return err
		}
		header := http.Header{}
		if set["token"] != "" {
			header.Set("Authorization", "Bearer "+set["token"])
		}
		return s.post(ctx, set["url"], body, header, nil)
	case ChannelWebhook:
		body, err := json.Marshal(n)
		if err != nil {
			return err
		}
		header := http.Header{}
		if set["secret"] != "" {
			m := hmac.New(sha256.New, []byte(set["secret"]))
			m.Write(body)
			header.Set(HeaderWebhookSignature, "sha256="+hex.EncodeToString(m.Sum(nil)))
		}
		return s.post(ctx, set["url"], body, header, nil)
	case ChannelTelegram:
		body, err := json.Marshal(map[string]string{"chat_id": set["chatId"], "text": n.Title + "\n" + n.Body})
		if err != nil {
			return err
		}
		return s.post(ctx, strings.TrimRight(s.TelegramBase, "/")+"/bot"+set["botToken"]+"/sendMessage", body, nil, nil)
	default:
		return fmt.Errorf("unknown channel %q", kind)
	}
}

// Encrypt seals a notification for one phone, see package relayapi.
func Encrypt(key []byte, n relayapi.Notification) (string, error) {
	plain, err := json.Marshal(n)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	_, _ = rand.Read(nonce)
	return base64.StdEncoding.EncodeToString(aead.Seal(nonce, nonce, plain, []byte(relayapi.AAD))), nil
}

// fit encrypts n, shortening the body and then the title until the ciphertext
// is within the relay limit.
func fit(key []byte, n relayapi.Notification) (string, error) {
	for {
		ciphertext, err := Encrypt(key, n)
		if err != nil || len(ciphertext) <= relayapi.MaxCiphertext {
			return ciphertext, err
		}
		switch {
		case n.Body != "":
			n.Body = halve(n.Body)
		case n.Title != "":
			n.Title = halve(n.Title)
		default:
			return "", errors.New("notification is too large")
		}
	}
}

func halve(s string) string {
	r := []rune(s)
	return string(r[:len(r)/2])
}

// push sends through the relay. The result is empty when the device can no
// longer receive pushes.
func (s *Service) push(ctx context.Context, set map[string]string, deviceID string, n relayapi.Notification) (string, error) {
	var token, platform string
	var sealed []byte
	err := s.DB.QueryRow(ctx, `SELECT push_token, platform, push_key_enc FROM devices
		WHERE id = $1 AND revoked_at IS NULL AND push_token IS NOT NULL AND push_key_enc IS NOT NULL`, deviceID).
		Scan(&token, &platform, &sealed)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	key, err := s.Box.Open(sealed, "push-key")
	if err != nil {
		return "", err
	}
	ciphertext, err := fit(key, n)
	if err != nil {
		return "", err
	}
	body, err := json.Marshal(relayapi.SendRequest{
		Platform: platform, Token: token, CollapseID: n.NotificationID, Ciphertext: ciphertext,
	})
	if err != nil {
		return "", err
	}
	private, err := base64.StdEncoding.DecodeString(set["privateKey"])
	if err != nil || len(private) != ed25519.PrivateKeySize {
		return "", errors.New("relay key is missing")
	}
	timestamp := strconv.FormatInt(time.Now().Unix(), 10)
	nonce := newID()
	header := http.Header{}
	header.Set(relayapi.HeaderInstance, set["instanceId"])
	header.Set(relayapi.HeaderTimestamp, timestamp)
	header.Set(relayapi.HeaderNonce, nonce)
	header.Set(relayapi.HeaderSignature, base64.StdEncoding.EncodeToString(
		ed25519.Sign(private, []byte(relayapi.SigningString(timestamp, nonce, body)))))

	var res relayapi.SendResponse
	if err := s.post(ctx, relayEndpoint(set["relayUrl"], "/v1/notifications"), body, header, &res); err != nil {
		return "", err
	}
	switch res.Result {
	case relayapi.ResultSent:
	case relayapi.ResultInvalidToken:
		if _, err := s.DB.Exec(ctx, `UPDATE devices SET push_token = NULL WHERE id = $1 AND push_token = $2`, deviceID, token); err != nil {
			return "", err
		}
	default:
		return "", errors.New("relay could not deliver")
	}
	return res.Result, nil
}
