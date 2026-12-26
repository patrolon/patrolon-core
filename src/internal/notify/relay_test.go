package notify

import (
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/patrolon/patrolon-protocol/clientmsg"

	"github.com/patrolon/patrolon-core/src/internal/database"
	"github.com/patrolon/patrolon-core/src/internal/secrets"
	"github.com/patrolon/patrolon-core/src/internal/testdb"
	"github.com/patrolon/patrolon-core/src/migrations"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The channel names the relay first, then PATROLON_RELAY_URL, then the default.
func TestRelayURLOrder(t *testing.T) {
	pool, err := database.Open(t.Context(), testdb.New(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := database.Migrate(t.Context(), pool, migrations.FS, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	box, err := secrets.LoadOrCreate(filepath.Join(t.TempDir(), "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	s := New(pool, box)
	var asked string
	s.HTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		asked = r.URL.String()
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"instanceId":"i"}`))}, nil
	})
	for _, c := range []struct{ env, channel, want string }{
		{"", "", DefaultRelayURL},
		{"https://env.example.com", "", "https://env.example.com"},
		{"https://env.example.com", "https://channel.example.com", "https://channel.example.com"},
	} {
		s.RelayURL = c.env
		// An empty value removes what the channel stored before.
		if err := s.Set(t.Context(), clientmsg.Channel{
			Type: ChannelNative, Settings: map[string]string{"relayUrl": c.channel, "invite": "code"},
		}, "test"); err != nil {
			t.Fatal(err)
		}
		if asked != c.want+"/v1/instances" {
			t.Errorf("env %q, channel %q: asked %s", c.env, c.channel, asked)
		}
	}
}
