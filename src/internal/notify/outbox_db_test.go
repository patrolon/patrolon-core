package notify

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/patrolon/patrolon-protocol/clientmsg"
	"github.com/patrolon/patrolon-protocol/domain"
	"github.com/patrolon/patrolon-protocol/relayapi"

	"github.com/patrolon/patrolon-core/src/internal/database"
	"github.com/patrolon/patrolon-core/src/internal/secrets"
	"github.com/patrolon/patrolon-core/src/internal/testdb"
	"github.com/patrolon/patrolon-core/src/migrations"
)

var quiet = slog.New(slog.DiscardHandler)

func setup(t *testing.T) (*pgxpool.Pool, *Service) {
	t.Helper()
	ctx := context.Background()
	pool, err := database.Open(ctx, testdb.New(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := database.Migrate(ctx, pool, migrations.FS, quiet); err != nil {
		t.Fatal(err)
	}
	box, err := secrets.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	return pool, New(pool, box)
}

// receiver records titles and answers with the status chosen per title.
type receiver struct {
	mu     sync.Mutex
	titles []string
	answer map[string]int
}

func (r *receiver) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	var n relayapi.Notification
	body, _ := io.ReadAll(req.Body)
	_ = json.Unmarshal(body, &n)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.titles = append(r.titles, n.Title)
	if status := r.answer[n.Title]; status != 0 {
		w.WriteHeader(status)
	}
}

func (r *receiver) got() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.titles)
}

func wait(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for range 200 {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("never happened: %s", what)
}

func run(t *testing.T, s *Service) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Run(ctx, quiet)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
}

func enqueue(t *testing.T, s *Service, titles ...string) {
	t.Helper()
	for _, title := range titles {
		if err := Enqueue(t.Context(), s.DB, "", domain.SeverityCritical, relayapi.Notification{Title: title}); err != nil {
			t.Fatal(err)
		}
	}
}

func set(t *testing.T, s *Service, kind string, settings map[string]string) {
	t.Helper()
	if err := s.Set(t.Context(), clientmsg.Channel{Type: kind, Enabled: true, Settings: settings}, "test"); err != nil {
		t.Fatal(err)
	}
}

func state(t *testing.T, pool *pgxpool.Pool, title string) (delivered, failed bool, attempts int) {
	t.Helper()
	if err := pool.QueryRow(t.Context(), `SELECT delivered_at IS NOT NULL, failed_at IS NOT NULL, attempts
		FROM outbox WHERE payload->'notification'->>'title' = $1`, title).Scan(&delivered, &failed, &attempts); err != nil {
		t.Fatal(err)
	}
	return delivered, failed, attempts
}

func TestSilentReceiverDelaysOnlyItself(t *testing.T) {
	_, s := setup(t)
	release := make(chan struct{})
	silent := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer silent.Close()
	defer close(release)
	hook := &receiver{}
	srv := httptest.NewServer(hook)
	defer srv.Close()

	set(t, s, ChannelNtfy, map[string]string{"url": silent.URL, "topic": "x"})
	set(t, s, ChannelWebhook, map[string]string{"url": srv.URL})
	enqueue(t, s, "1", "2", "3")
	run(t, s)

	// Well within the send timeout of the silent receiver.
	wait(t, "webhook delivery", func() bool { return len(hook.got()) == 3 })
	if got := strings.Join(hook.got(), ""); got != "123" {
		t.Errorf("order = %s", got)
	}
}

func TestPermanentAndTemporaryFailures(t *testing.T) {
	pool, s := setup(t)
	hook := &receiver{answer: map[string]int{"gone": 404, "busy": 503}}
	srv := httptest.NewServer(hook)
	defer srv.Close()
	set(t, s, ChannelWebhook, map[string]string{"url": srv.URL})
	enqueue(t, s, "gone", "busy", "after")
	run(t, s)

	wait(t, "first retry pending", func() bool {
		_, _, attempts := state(t, pool, "busy")
		return attempts == 1
	})
	if _, failed, _ := state(t, pool, "gone"); !failed {
		t.Error("a 404 must not be retried")
	}
	time.Sleep(1500 * time.Millisecond)
	if _, failed, attempts := state(t, pool, "busy"); failed || attempts != 1 {
		t.Errorf("503: failed %v after %d attempts", failed, attempts)
	}
	if got := hook.got(); slices.Contains(got, "after") {
		t.Errorf("a later message overtook a waiting one: %v", got)
	}

	// After a day of failures it is given up and the queue moves on.
	if _, err := pool.Exec(t.Context(), `UPDATE outbox SET created_at = now() - interval '25 hours', next_attempt_at = now()
		WHERE payload->'notification'->>'title' = 'busy'`); err != nil {
		t.Fatal(err)
	}
	wait(t, "queue moves on", func() bool {
		delivered, _, _ := state(t, pool, "after")
		return delivered
	})
	if _, failed, _ := state(t, pool, "busy"); !failed {
		t.Error("old message still waiting")
	}
}

func TestEveryPhoneHasItsOwnQueue(t *testing.T) {
	pool, s := setup(t)
	for _, device := range []string{"a", "a", "b"} {
		if _, err := pool.Exec(t.Context(), `INSERT INTO outbox (topic, payload) VALUES ('native', jsonb_build_object('deviceId', $1::text))`, device); err != nil {
			t.Fatal(err)
		}
	}
	due, err := s.due(t.Context())
	if err != nil || len(due) != 2 {
		t.Fatalf("due = %+v, %v", due, err)
	}
}

// A host filter narrows what belongs to a host; a UPS or a check belongs to none.
func TestHostFilterKeepsHostlessNotifications(t *testing.T) {
	pool, s := setup(t)
	chosen, other := uuid.NewString(), uuid.NewString()
	for _, sql := range []string{
		`INSERT INTO notification_channels (kind, settings_enc, enabled) VALUES ('native', ''::bytea, true)`,
		`INSERT INTO devices (name, platform, public_key, push_token, preferences)
			VALUES ('phone', 'ios', 'k', 't', jsonb_build_object('hostIds', jsonb_build_array('` + chosen + `')))`,
	} {
		if _, err := pool.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	for title, host := range map[string]string{"chosen": chosen, "other": other, "hostless": ""} {
		if err := Enqueue(t.Context(), s.DB, host, domain.SeverityCritical, relayapi.Notification{Title: title}); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := pool.Query(t.Context(), `SELECT payload->'notification'->>'title' FROM outbox ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || !slices.Equal(got, []string{"chosen", "hostless"}) {
		t.Errorf("queued = %v, %v", got, err)
	}
}

func TestNtfyTokenStaysWithItsAddress(t *testing.T) {
	_, s := setup(t)
	token := func() string {
		t.Helper()
		c, err := s.load(t.Context(), ChannelNtfy)
		if err != nil {
			t.Fatal(err)
		}
		return c.settings["token"]
	}
	set(t, s, ChannelNtfy, map[string]string{"url": "https://a.example", "topic": "t", "token": "secret"})
	set(t, s, ChannelNtfy, map[string]string{"url": "https://a.example", "topic": "u", "token": masked})
	if token() != "secret" {
		t.Error("token lost without a change of address")
	}
	set(t, s, ChannelNtfy, map[string]string{"url": "https://b.example", "token": masked})
	if got := token(); got != "" {
		t.Errorf("token followed to a new address: %q", got)
	}
	set(t, s, ChannelNtfy, map[string]string{"url": "https://c.example", "token": "new"})
	if token() != "new" {
		t.Error("a token sent with the address is lost")
	}
}
