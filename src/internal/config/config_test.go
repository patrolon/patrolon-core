package config

import (
	"log/slog"
	"reflect"
	"testing"
	"time"
)

func TestLoad(t *testing.T) {
	const db = "postgres://localhost/patrolon"
	tests := []struct {
		name    string
		env     map[string]string
		want    Config
		wantErr bool
	}{
		{
			name: "defaults",
			env:  map[string]string{"PATROLON_DATABASE_URL": db},
			want: Config{
				HTTPAddr: ":8080", DatabaseURL: db, LogLevel: slog.LevelInfo,
				LogFormat: FormatJSON, ShutdownTimeout: 10 * time.Second,
				KeyFile: DefaultKeyFile, CPUPercent: 90, MemoryPercent: 90, DiskPercent: 90, PoolPercent: 80, DriveCelsius: 55, HistoryDays: 90,
			},
		},
		{
			name: "overrides",
			env: map[string]string{
				"PATROLON_DATABASE_URL":     db,
				"PATROLON_HTTP_ADDR":        "127.0.0.1:9000",
				"PATROLON_LOG_LEVEL":        "debug",
				"PATROLON_LOG_FORMAT":       "text",
				"PATROLON_SHUTDOWN_TIMEOUT": "3s",
			},
			want: Config{
				HTTPAddr: "127.0.0.1:9000", DatabaseURL: db, LogLevel: slog.LevelDebug,
				LogFormat: FormatText, ShutdownTimeout: 3 * time.Second,
				KeyFile: DefaultKeyFile, CPUPercent: 90, MemoryPercent: 90, DiskPercent: 90, PoolPercent: 80, DriveCelsius: 55, HistoryDays: 90,
			},
		},
		{name: "short admin token", env: map[string]string{"PATROLON_DATABASE_URL": db, "PATROLON_ADMIN_TOKEN": "short"}, wantErr: true},
		{name: "bad public url", env: map[string]string{"PATROLON_DATABASE_URL": db, "PATROLON_PUBLIC_URLS": "nas:8080"}, wantErr: true},
		{name: "bad proxy", env: map[string]string{"PATROLON_DATABASE_URL": db, "PATROLON_TRUSTED_PROXIES": "admin"}, wantErr: true},
		{name: "history too short", env: map[string]string{"PATROLON_DATABASE_URL": db, "PATROLON_HISTORY_DAYS": "3"}, wantErr: true},
		{name: "bad threshold", env: map[string]string{"PATROLON_DATABASE_URL": db, "PATROLON_CPU_THRESHOLD": "101"}, wantErr: true},
		{name: "missing database", env: map[string]string{}, wantErr: true},
		{name: "bad address", env: map[string]string{"PATROLON_DATABASE_URL": db, "PATROLON_HTTP_ADDR": "8080"}, wantErr: true},
		{name: "bad level", env: map[string]string{"PATROLON_DATABASE_URL": db, "PATROLON_LOG_LEVEL": "loud"}, wantErr: true},
		{name: "bad format", env: map[string]string{"PATROLON_DATABASE_URL": db, "PATROLON_LOG_FORMAT": "xml"}, wantErr: true},
		{name: "bad timeout", env: map[string]string{"PATROLON_DATABASE_URL": db, "PATROLON_SHUTDOWN_TIMEOUT": "-1s"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Load(func(k string) string { return tt.env[k] })
			if (err != nil) != tt.wantErr {
				t.Fatalf("Load() error = %v, wantErr %v", err, tt.wantErr)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Load() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestPlaceholderAdminToken(t *testing.T) {
	for _, token := range []string{"CHANGE_TO_openssl_rand_hex_32", "replace-me-with-a-token", "<your admin token>"} {
		env := map[string]string{"PATROLON_DATABASE_URL": "postgres://x", "PATROLON_ADMIN_TOKEN": token}
		if _, err := Load(func(k string) string { return env[k] }); err == nil {
			t.Errorf("%q was accepted", token)
		}
	}
}

func TestRelayURL(t *testing.T) {
	load := func(value string) (Config, error) {
		env := map[string]string{"PATROLON_DATABASE_URL": "postgres://x", "PATROLON_RELAY_URL": value}
		return Load(func(k string) string { return env[k] })
	}
	if cfg, err := load("https://push.example.com"); err != nil || cfg.RelayURL != "https://push.example.com" {
		t.Errorf("valid url: %q, %v", cfg.RelayURL, err)
	}
	for _, bad := range []string{"push.example.com", "ftp://push.example.com", "https://user@push.example.com", "https://"} {
		if _, err := load(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestChecksBlockPrivate(t *testing.T) {
	load := func(value string) (Config, error) {
		env := map[string]string{"PATROLON_DATABASE_URL": "postgres://x", "PATROLON_CHECKS_BLOCK_PRIVATE": value}
		return Load(func(k string) string { return env[k] })
	}
	for value, want := range map[string]bool{"": false, "false": false, "true": true} {
		if cfg, err := load(value); err != nil || cfg.ChecksBlockPrivate != want {
			t.Errorf("%q = %v, %v", value, cfg.ChecksBlockPrivate, err)
		}
	}
	if _, err := load("yes please"); err == nil {
		t.Error("an invalid value was accepted")
	}
}
