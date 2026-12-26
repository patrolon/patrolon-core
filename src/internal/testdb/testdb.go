// Package testdb gives integration tests a fresh PostgreSQL database.
package testdb

import (
	"context"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// New creates an empty database and drops it after the test. It needs
// PATROLON_TEST_DATABASE_URL, a postgres:// URL of a disposable server.
func New(t *testing.T) string {
	t.Helper()
	base := os.Getenv("PATROLON_TEST_DATABASE_URL")
	if base == "" {
		t.Skip("PATROLON_TEST_DATABASE_URL not set")
	}
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal("PATROLON_TEST_DATABASE_URL is not a URL")
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	name := "patrolon_test_" + strconv.FormatInt(time.Now().UnixNano(), 36)
	if _, err := conn.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := conn.Exec(ctx, "DROP DATABASE "+name+" WITH (FORCE)"); err != nil {
			t.Error(err)
		}
		_ = conn.Close(ctx)
	})
	u.Path = "/" + name
	return u.String()
}
