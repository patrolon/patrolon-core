package main

import (
	"context"
	"testing"
)

func TestRunRejectsBadArguments(t *testing.T) {
	for _, args := range [][]string{{"nope"}, {"serve", "extra"}, {"pair", "--nope"}, {"devices"}, {"apikey", "create"}} {
		if err := run(context.Background(), args); err == nil {
			t.Errorf("run(%v) = nil, want error", args)
		}
	}
}

func TestHealthURL(t *testing.T) {
	tests := map[string]string{
		":8080":          "http://127.0.0.1:8080/healthz",
		"0.0.0.0:9000":   "http://127.0.0.1:9000/healthz",
		"[::]:9000":      "http://127.0.0.1:9000/healthz",
		"10.0.0.2:80":    "http://10.0.0.2:80/healthz",
		"localhost:8080": "http://localhost:8080/healthz",
	}
	for addr, want := range tests {
		got, err := healthURL(addr)
		if err != nil || got != want {
			t.Errorf("healthURL(%q) = %q, %v; want %q", addr, got, err, want)
		}
	}
}
