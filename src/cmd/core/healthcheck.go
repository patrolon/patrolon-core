package main

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/patrolon/patrolon-core/src/internal/config"
)

// healthcheck probes the local server, for images without a shell.
func healthcheck(ctx context.Context, args []string) error {
	if len(args) != 0 {
		return errUsage
	}
	url, err := healthURL(cmp.Or(os.Getenv("PATROLON_HTTP_ADDR"), config.DefaultHTTPAddr))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil) //nolint:gosec // address is operator configuration
	if err != nil {
		return err
	}
	res, err := http.DefaultClient.Do(req) //nolint:gosec // same local URL
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("unhealthy: status %d", res.StatusCode)
	}
	return nil
}

func healthURL(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("PATROLON_HTTP_ADDR: %w", err)
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port) + "/healthz", nil
}
