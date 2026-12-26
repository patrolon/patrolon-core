package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	qrcode "github.com/skip2/go-qrcode"

	"github.com/patrolon/patrolon-core/src/internal/auth"
	"github.com/patrolon/patrolon-core/src/internal/config"
	"github.com/patrolon/patrolon-core/src/internal/database"
	"github.com/patrolon/patrolon-core/src/internal/notify"
	"github.com/patrolon/patrolon-core/src/internal/secrets"
)

const cliActor = "cli"

// withServices connects the command line to the database of the running Core.
func withServices(ctx context.Context, fn func(context.Context, *auth.Registry, *notify.Service) error) error {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	pool, err := database.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	box, err := secrets.LoadOrCreate(cfg.KeyFile)
	if err != nil {
		return err
	}
	notifier := notify.New(pool, box)
	notifier.RelayURL = cfg.RelayURL
	return fn(ctx, &auth.Registry{DB: pool, Box: box, PublicURLs: cfg.PublicURLs}, notifier)
}

// pair prints a single use code, and for phones a QR code.
func pair(ctx context.Context, args []string) error {
	kind := auth.KindDevice
	switch {
	case len(args) == 1 && args[0] == "--agent":
		kind = auth.KindAgent
	case len(args) != 0:
		return errUsage
	}
	return withServices(ctx, func(ctx context.Context, r *auth.Registry, _ *notify.Service) error {
		code, err := r.CreateCode(ctx, kind, cliActor)
		if err != nil {
			return err
		}
		if code.QR != "" && len(r.PublicURLs) > 0 {
			qr, err := qrcode.New(code.QR, qrcode.Medium)
			if err != nil {
				return err
			}
			fmt.Print(qr.ToSmallString(false))
			fmt.Printf("Address: %s\n", strings.Join(r.PublicURLs, ", "))
		} else if kind == auth.KindDevice {
			fmt.Println("Set PATROLON_PUBLIC_URLS to get a QR code.")
		}
		fmt.Printf("Code: %s (%s, single use, valid until %s)\n", code.Code, kind, code.ExpiresAt.Local().Format("15:04:05"))
		return nil
	})
}

func table(header string, rows func(io.Writer)) error {
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	// Write errors surface in Flush.
	_, _ = fmt.Fprintln(w, header)
	rows(w)
	return w.Flush()
}

func devices(ctx context.Context, args []string) error {
	list := len(args) == 1 && args[0] == "list"
	if revoke := len(args) == 2 && args[0] == "revoke"; !list && !revoke {
		return errUsage
	}
	return withServices(ctx, func(ctx context.Context, r *auth.Registry, _ *notify.Service) error {
		if !list {
			return r.RevokeDevice(ctx, args[1], cliActor)
		}
		all, err := r.Devices(ctx)
		if err != nil {
			return err
		}
		return table("ID\tNAME\tPLATFORM\tLAST SEEN", func(w io.Writer) {
			for _, d := range all {
				seen := "never"
				if d.LastSeen != nil {
					seen = d.LastSeen.Local().Format(time.DateTime)
				}
				_, _ = fmt.Fprintf(w, "%s\t%q\t%s\t%s\n", d.ID, d.Name, d.Platform, seen)
			}
		})
	})
}

func apikey(ctx context.Context, args []string) error {
	var action string
	if len(args) > 0 {
		action = args[0]
	}
	want := map[string]int{"list": 1, "create": 2, "revoke": 2}
	if n, ok := want[action]; !ok || len(args) != n {
		return errUsage
	}
	return withServices(ctx, func(ctx context.Context, r *auth.Registry, _ *notify.Service) error {
		switch action {
		case "create":
			key, err := r.CreateAPIKey(ctx, args[1], cliActor)
			if err != nil {
				return err
			}
			fmt.Printf("Key (shown once): %s\n", key.Key)
			return nil
		case "revoke":
			return r.RevokeAPIKey(ctx, args[1], cliActor)
		}
		keys, err := r.APIKeys(ctx)
		if err != nil {
			return err
		}
		return table("ID\tNAME\tCREATED", func(w io.Writer) {
			for _, k := range keys {
				_, _ = fmt.Fprintf(w, "%s\t%q\t%s\n", k.ID, k.Name, k.CreatedAt.Local().Format(time.DateTime))
			}
		})
	})
}

func relay(ctx context.Context, args []string) error {
	if len(args) < 2 || len(args) > 3 || args[0] != "register" {
		return errUsage
	}
	url := ""
	if len(args) == 3 {
		url = args[2]
	}
	return withServices(ctx, func(ctx context.Context, _ *auth.Registry, n *notify.Service) error {
		if err := n.RegisterRelay(ctx, url, args[1]); err != nil {
			return err
		}
		fmt.Println("Registered. Native Push is enabled.")
		return nil
	})
}
