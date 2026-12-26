package database

import (
	"context"
	"log/slog"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/patrolon/patrolon-core/src/internal/testdb"
	"github.com/patrolon/patrolon-core/src/migrations"
)

func TestLoadMigrations(t *testing.T) {
	file := &fstest.MapFile{Data: []byte("SELECT 1")}
	tests := []struct {
		name    string
		fs      fstest.MapFS
		want    []int
		wantErr bool
	}{
		{name: "ordered by number", fs: fstest.MapFS{"10_b.sql": file, "0002_a.sql": file}, want: []int{2, 10}},
		{name: "duplicate version", fs: fstest.MapFS{"0001_a.sql": file, "1_b.sql": file}, wantErr: true},
		{name: "bad name", fs: fstest.MapFS{"init.sql": file}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := loadMigrations(tt.fs)
			if (err != nil) != tt.wantErr {
				t.Fatalf("error = %v, wantErr %v", err, tt.wantErr)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("got %d migrations, want %d", len(got), len(tt.want))
			}
			for i, v := range tt.want {
				if got[i].version != v {
					t.Errorf("version[%d] = %d, want %d", i, got[i].version, v)
				}
			}
		})
	}
}

func TestEmbeddedMigrations(t *testing.T) {
	got, err := loadMigrations(migrations.FS)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) == 0 || got[0].version != 1 {
		t.Fatalf("expected migration 1, got %d files", len(got))
	}
}

// TestMigrate needs PATROLON_TEST_DATABASE_URL.
func TestMigrate(t *testing.T) {
	url := testdb.New(t)
	ctx := context.Background()
	pool, err := Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	// Concurrent and repeated runs must apply each file once.
	var wg sync.WaitGroup
	for range 3 {
		wg.Go(func() {
			if err := Migrate(ctx, pool, migrations.FS, slog.New(slog.DiscardHandler)); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()

	want, err := loadMigrations(migrations.FS)
	if err != nil {
		t.Fatal(err)
	}
	var count int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM schema_migrations").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != len(want) {
		t.Errorf("applied = %d, want %d", count, len(want))
	}
}
