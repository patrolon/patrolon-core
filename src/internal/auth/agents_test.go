package auth

import (
	"context"
	"log/slog"
	"testing"

	"github.com/patrolon/patrolon-core/src/internal/database"
	"github.com/patrolon/patrolon-core/src/internal/testdb"
	"github.com/patrolon/patrolon-core/src/migrations"
)

func TestAgentsCarryHostOS(t *testing.T) {
	url := testdb.New(t)
	ctx := context.Background()
	pool, err := database.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := database.Migrate(ctx, pool, migrations.FS, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `
		WITH a AS (
			INSERT INTO agents (public_key, kind, created_at)
			VALUES ('\x01', 'linux', now() - interval '1 hour'), ('\x02', 'linux', now())
			RETURNING id, public_key
		)
		INSERT INTO hosts (agent_id, name, os) SELECT id, 'edge', 'traefik' FROM a WHERE public_key = '\x01'`); err != nil {
		t.Fatal(err)
	}
	got, err := (&Registry{DB: pool}).Agents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d agents, want 2", len(got))
	}
	if got[0].Name != "edge" || got[0].OS != "traefik" {
		t.Errorf("agent with a host = %+v", got[0])
	}
	if got[1].Name != "" || got[1].OS != "" {
		t.Errorf("agent without a host = %+v", got[1])
	}
}
