// Package config reads the Core settings from the environment.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/patrolon/patrolon-core/src/internal/notify"
)

// Config is the runtime configuration of Core.
type Config struct {
	HTTPAddr        string
	DatabaseURL     string
	LogLevel        slog.Level
	LogFormat       string
	ShutdownTimeout time.Duration

	AdminToken     string
	AdminRecovery  bool
	KeyFile        string
	PublicURLs     []string
	TrustedProxies []netip.Prefix
	CPUPercent     float64
	MemoryPercent  float64
	DiskPercent    float64
	PoolPercent    float64
	DriveCelsius   float64
	HistoryDays    int
	// RelayURL is the Native Push relay; empty keeps the built in one.
	RelayURL string
	// ChecksBlockPrivate refuses HTTP and TCP checks of private addresses.
	ChecksBlockPrivate bool
}

// DefaultKeyFile holds the master key that encrypts stored secrets.
const DefaultKeyFile = "/var/lib/patrolon/master.key"

const minAdminToken = 16

// Log formats.
const (
	FormatJSON = "json"
	FormatText = "text"
)

// DefaultHTTPAddr is used when PATROLON_HTTP_ADDR is empty.
const DefaultHTTPAddr = ":8080"

func list(s string) []string {
	var out []string
	for part := range strings.SplitSeq(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// Load builds a Config using getenv, usually os.Getenv. All problems are
// reported together. Secret values never appear in the error.
func Load(getenv func(string) string) (Config, error) {
	get := func(key, fallback string) string {
		if v := strings.TrimSpace(getenv(key)); v != "" {
			return v
		}
		return fallback
	}

	cfg := Config{
		HTTPAddr:    get("PATROLON_HTTP_ADDR", DefaultHTTPAddr),
		DatabaseURL: get("PATROLON_DATABASE_URL", ""),
		LogFormat:   get("PATROLON_LOG_FORMAT", FormatJSON),
	}

	var errs []error
	if cfg.DatabaseURL == "" {
		errs = append(errs, errors.New("PATROLON_DATABASE_URL is required"))
	}
	if _, _, err := net.SplitHostPort(cfg.HTTPAddr); err != nil {
		errs = append(errs, fmt.Errorf("PATROLON_HTTP_ADDR: %w", err))
	}
	if err := cfg.LogLevel.UnmarshalText([]byte(get("PATROLON_LOG_LEVEL", "info"))); err != nil {
		errs = append(errs, fmt.Errorf("PATROLON_LOG_LEVEL: %w", err))
	}
	if cfg.LogFormat != FormatJSON && cfg.LogFormat != FormatText {
		errs = append(errs, fmt.Errorf("PATROLON_LOG_FORMAT must be %q or %q", FormatJSON, FormatText))
	}
	timeout, err := time.ParseDuration(get("PATROLON_SHUTDOWN_TIMEOUT", "10s"))
	if err != nil || timeout <= 0 {
		errs = append(errs, errors.New("PATROLON_SHUTDOWN_TIMEOUT must be a positive duration"))
	}
	cfg.ShutdownTimeout = timeout

	cfg.AdminToken = get("PATROLON_ADMIN_TOKEN", "")
	if cfg.AdminToken != "" && len(cfg.AdminToken) < minAdminToken {
		errs = append(errs, fmt.Errorf("PATROLON_ADMIN_TOKEN must have at least %d characters", minAdminToken))
	}
	recovery, err := strconv.ParseBool(get("PATROLON_ADMIN_RECOVERY", "false"))
	if err != nil {
		errs = append(errs, errors.New("PATROLON_ADMIN_RECOVERY must be true or false"))
	}
	if recovery && cfg.AdminToken == "" {
		errs = append(errs, errors.New("PATROLON_ADMIN_RECOVERY needs PATROLON_ADMIN_TOKEN"))
	}
	cfg.AdminRecovery = recovery
	if placeholder(cfg.AdminToken) {
		errs = append(errs, errors.New("PATROLON_ADMIN_TOKEN is an example value, generate one with: openssl rand -hex 32"))
	}
	cfg.ChecksBlockPrivate, err = strconv.ParseBool(get("PATROLON_CHECKS_BLOCK_PRIVATE", "false"))
	if err != nil {
		errs = append(errs, errors.New("PATROLON_CHECKS_BLOCK_PRIVATE must be true or false"))
	}
	cfg.RelayURL = get("PATROLON_RELAY_URL", "")
	if cfg.RelayURL != "" && !notify.ValidURL(cfg.RelayURL) {
		errs = append(errs, errors.New("PATROLON_RELAY_URL must be an http(s) url"))
	}
	cfg.KeyFile = get("PATROLON_KEY_FILE", DefaultKeyFile)
	for _, raw := range list(get("PATROLON_PUBLIC_URLS", "")) {
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
			errs = append(errs, errors.New("PATROLON_PUBLIC_URLS must be comma separated http(s) urls"))
			continue
		}
		cfg.PublicURLs = append(cfg.PublicURLs, strings.TrimRight(raw, "/"))
	}
	for _, raw := range list(get("PATROLON_TRUSTED_PROXIES", "")) {
		prefix, err := netip.ParsePrefix(raw)
		if addr, addrErr := netip.ParseAddr(raw); addrErr == nil {
			prefix, err = netip.PrefixFrom(addr, addr.BitLen()), nil
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("PATROLON_TRUSTED_PROXIES: %w", err))
			continue
		}
		cfg.TrustedProxies = append(cfg.TrustedProxies, prefix)
	}
	for _, t := range []struct {
		key string
		dst *float64
	}{
		{"PATROLON_CPU_THRESHOLD", &cfg.CPUPercent},
		{"PATROLON_MEMORY_THRESHOLD", &cfg.MemoryPercent},
		{"PATROLON_DISK_THRESHOLD", &cfg.DiskPercent},
		{"PATROLON_POOL_THRESHOLD", &cfg.PoolPercent},
		{"PATROLON_DRIVE_TEMPERATURE_THRESHOLD", &cfg.DriveCelsius},
	} {
		fallback := "90"
		switch t.dst {
		case &cfg.PoolPercent:
			fallback = "80"
		case &cfg.DriveCelsius:
			fallback = "55"
		}
		v, err := strconv.ParseFloat(get(t.key, fallback), 64)
		if err != nil || v < 0 || v > 100 {
			errs = append(errs, fmt.Errorf("%s must be 0 (off) to 100", t.key))
		}
		*t.dst = v
	}

	// The longest health history shows 7 days, so less would hide outages.
	days, err := strconv.Atoi(get("PATROLON_HISTORY_DAYS", "90"))
	if err != nil || days != 0 && (days < 7 || days > 36500) {
		errs = append(errs, errors.New("PATROLON_HISTORY_DAYS must be 0 (keep all) or at least 7"))
	}
	cfg.HistoryDays = days

	if err := errors.Join(errs...); err != nil {
		return Config{}, fmt.Errorf("config: %w", err)
	}
	return cfg, nil
}

// placeholder reports whether a secret was copied from an example.
func placeholder(secret string) bool {
	lower := strings.ToLower(secret)
	return slices.ContainsFunc([]string{"change", "replace", "openssl", "your_", "your-", "<"}, func(mark string) bool {
		return strings.Contains(lower, mark)
	})
}
