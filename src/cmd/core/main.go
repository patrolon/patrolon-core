// Command core is the Patrolon backend.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

// version is overridden at build time with -ldflags "-X main.version=...".
var version = "0.0.1"

// command is one subcommand; each lives in its own file.
type command struct {
	run   func(ctx context.Context, args []string) error
	usage string
}

var commands = map[string]command{
	"serve":       {serve, "serve"},
	"healthcheck": {healthcheck, "healthcheck"},
	"pair":        {pair, "pair [--agent]"},
	"devices":     {devices, "devices list | devices revoke <id>"},
	"apikey":      {apikey, "apikey create <name> | apikey list | apikey revoke <id>"},
	"relay":       {relay, "relay register <invite-code> [relay-url]"},
}

var errUsage = errors.New("wrong arguments")

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:])
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, "patrolon-core:", err)
		os.Exit(1)
	}
}

// run dispatches to a subcommand; serve is the default.
func run(ctx context.Context, args []string) error {
	name := "serve"
	if len(args) > 0 {
		name, args = args[0], args[1:]
	}
	cmd, ok := commands[name]
	if !ok {
		return fmt.Errorf("unknown command %q", name)
	}
	err := cmd.run(ctx, args)
	if errors.Is(err, errUsage) {
		return fmt.Errorf("usage: patrolon-core %s", cmd.usage)
	}
	return err
}
