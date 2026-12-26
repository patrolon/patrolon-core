package notify

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/patrolon/patrolon-protocol/domain"
	"github.com/patrolon/patrolon-protocol/relayapi"

	"github.com/patrolon/patrolon-core/src/internal/store"
)

const (
	// maxAge is how long a message is retried before it is given up.
	maxAge      = 24 * time.Hour
	maxBackoff  = 15 * time.Minute
	sendTimeout = 15 * time.Second
	lease       = time.Minute
	pushWorkers = 8
)

var errBadMessage = errors.New("unreadable message")

type message struct {
	Notification relayapi.Notification `json:"notification"`
	DeviceID     string                `json:"deviceId,omitempty"`
}

// Enqueue adds one outbox row per enabled channel, and per matching device for
// Native Push. Call it inside the transaction that changes the incident.
func Enqueue(ctx context.Context, db store.DB, hostID string, severity domain.Severity, n relayapi.Notification) error {
	n.NotificationID = newID()
	n.SentAt = time.Now().UTC()
	payload, err := json.Marshal(message{Notification: n})
	if err != nil {
		return err
	}
	if _, err := db.Exec(ctx, `INSERT INTO outbox (topic, payload)
		SELECT kind, $1::jsonb FROM notification_channels WHERE enabled AND kind <> 'native'`, payload); err != nil {
		return err
	}
	_, err = db.Exec(ctx, `INSERT INTO outbox (topic, payload)
		SELECT 'native', $1::jsonb || jsonb_build_object('deviceId', d.id)
		FROM devices d, notification_channels c
		WHERE c.kind = 'native' AND c.enabled AND d.revoked_at IS NULL AND d.push_token IS NOT NULL
		AND array_position(ARRAY['info','warning','critical'], $2::text)
			>= array_position(ARRAY['info','warning','critical'], coalesce(nullif(d.preferences->>'minSeverity', ''), 'info'))
		AND ($3::text = '' OR coalesce(jsonb_array_length(d.preferences->'hostIds'), 0) = 0 OR d.preferences->'hostIds' ? $3::text)`,
		payload, string(severity), hostID)
	return err
}

// backoff doubles from 5 seconds up to a quarter of an hour.
func backoff(attempts int) time.Duration {
	return min(5*time.Second<<min(attempts, 10), maxBackoff)
}

// retryIn honors a longer Retry-After of the receiver.
func retryIn(attempts int, err error) time.Duration {
	wait := backoff(attempts)
	var status *statusError
	if errors.As(err, &status) {
		wait = max(wait, status.retryAfter)
	}
	return wait
}

// permanent reports an answer that no retry of the same message can change.
// Rejected credentials are not among them: an administrator can fix those.
func permanent(err error) bool {
	if errors.Is(err, errBadMessage) {
		return true
	}
	var status *statusError
	if !errors.As(err, &status) {
		return false
	}
	switch status.status {
	case http.StatusBadRequest, http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusGone,
		http.StatusRequestEntityTooLarge, http.StatusUnsupportedMediaType, http.StatusUnprocessableEntity:
		return true
	}
	return false
}

// destination is one queue: a server wide channel, or one device of Native Push.
type destination struct {
	Topic, Device string
}

// due lists the destinations whose oldest waiting message may be sent.
func (s *Service) due(ctx context.Context) ([]destination, error) {
	rows, err := s.DB.Query(ctx, `SELECT topic, device FROM (
		SELECT DISTINCT ON (topic, coalesce(payload->>'deviceId', ''))
			topic, coalesce(payload->>'deviceId', '') AS device, next_attempt_at
		FROM outbox WHERE delivered_at IS NULL AND failed_at IS NULL
		ORDER BY topic, coalesce(payload->>'deviceId', ''), seq
	) head WHERE next_attempt_at <= now()`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[destination])
}

// deliverNext sends the oldest message of a destination and reports whether
// the next one may follow. No connection is held while sending: the message is
// leased by moving its next attempt into the future.
func (s *Service) deliverNext(ctx context.Context, log *slog.Logger, to destination) (bool, error) {
	var id string
	var payload []byte
	var attempts int
	err := s.DB.QueryRow(ctx, `UPDATE outbox SET next_attempt_at = now() + make_interval(secs => $3)
		WHERE id = (SELECT id FROM outbox WHERE delivered_at IS NULL AND failed_at IS NULL
			AND topic = $1 AND coalesce(payload->>'deviceId', '') = $2 ORDER BY seq LIMIT 1)
		AND next_attempt_at <= now()
		RETURNING id::text, payload, attempts`, to.Topic, to.Device, lease.Seconds()).Scan(&id, &payload, &attempts)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}

	var msg message
	var result string
	var sendErr error
	if json.Unmarshal(payload, &msg) != nil {
		sendErr = errBadMessage
	} else {
		sendCtx, cancel := context.WithTimeout(ctx, sendTimeout)
		result, sendErr = s.deliver(sendCtx, to.Topic, msg)
		cancel()
	}
	if ctx.Err() != nil {
		return false, nil // shutting down; the lease runs out and it is sent again
	}

	next := true
	if sendErr == nil {
		_, err = s.DB.Exec(ctx, `UPDATE outbox SET delivered_at = now(), attempts = attempts + 1, last_error = NULL WHERE id = $1`, id)
	} else {
		result = "error"
		log.Warn("notification failed", "channel", to.Topic, "attempt", attempts+1, "error", sendErr)
		var gaveUp bool
		err = s.DB.QueryRow(ctx, `UPDATE outbox SET attempts = attempts + 1, last_error = $2,
			next_attempt_at = now() + make_interval(secs => $3),
			failed_at = CASE WHEN $4 OR created_at <= now() - make_interval(secs => $5) THEN now() END
			WHERE id = $1 RETURNING failed_at IS NOT NULL`,
			id, sendErr.Error(), retryIn(attempts, sendErr).Seconds(), permanent(sendErr), maxAge.Seconds()).Scan(&gaveUp)
		// Later messages wait behind one that will be retried.
		next = gaveUp
	}
	if err != nil {
		return false, err
	}
	_, err = s.DB.Exec(ctx, `INSERT INTO notification_log (notification_id, device_id, channel, result)
		VALUES ($1, (SELECT id FROM devices WHERE id = nullif($2, '')::uuid), $3, $4)`,
		msg.Notification.NotificationID, msg.DeviceID, to.Topic, result)
	return next, err
}

func (s *Service) deliver(ctx context.Context, topic string, msg message) (string, error) {
	c, err := s.load(ctx, topic)
	if err != nil {
		return "", err
	}
	if !c.enabled {
		return "skipped", nil
	}
	if topic == ChannelNative {
		result, err := s.push(ctx, c.settings, msg.DeviceID, msg.Notification)
		if err == nil && result == "" {
			result = "skipped"
		}
		return result, err
	}
	return "sent", s.send(ctx, topic, c.settings, msg.Notification)
}

// Run delivers until ctx is cancelled. Every destination has its own worker, so
// a receiver that does not answer delays only itself; each queue stays in order.
func (s *Service) Run(ctx context.Context, log *slog.Logger) {
	var wg sync.WaitGroup
	defer wg.Wait()
	var mu sync.Mutex
	busy := map[destination]bool{}
	pushes := make(chan struct{}, pushWorkers)

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		due, err := s.due(ctx)
		if err != nil && ctx.Err() == nil {
			log.Error("outbox", "error", err)
		}
		for _, to := range due {
			mu.Lock()
			running := busy[to]
			busy[to] = true
			mu.Unlock()
			if running {
				continue
			}
			wg.Go(func() {
				defer func() {
					mu.Lock()
					delete(busy, to)
					mu.Unlock()
				}()
				// Many devices share the relay; limit the parallel sends.
				if to.Topic == ChannelNative {
					pushes <- struct{}{}
					defer func() { <-pushes }()
				}
				for ctx.Err() == nil {
					more, err := s.deliverNext(ctx, log, to)
					if err != nil && ctx.Err() == nil {
						log.Error("outbox", "channel", to.Topic, "error", err)
					}
					if err != nil || !more {
						return
					}
				}
			})
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
