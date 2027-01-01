package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"sync"
	"time"

	"github.com/patrolon/patrolon-protocol/envelope"
	"github.com/patrolon/patrolon-protocol/restapi"

	"github.com/patrolon/patrolon-core/src/internal/api"
	"github.com/patrolon/patrolon-core/src/internal/auth"
	"github.com/patrolon/patrolon-core/src/internal/config"
	"github.com/patrolon/patrolon-core/src/internal/database"
	"github.com/patrolon/patrolon-core/src/internal/httpapi"
	"github.com/patrolon/patrolon-core/src/internal/logging"
	"github.com/patrolon/patrolon-core/src/internal/monitor"
	"github.com/patrolon/patrolon-core/src/internal/notify"
	"github.com/patrolon/patrolon-core/src/internal/secrets"
	"github.com/patrolon/patrolon-core/src/internal/store"
	"github.com/patrolon/patrolon-core/src/internal/wshub"
	"github.com/patrolon/patrolon-core/src/migrations"
)

// Oldest and preferred client versions reported by /api/v1/info.
const (
	minimumAgentVersion      = "0.0.1"
	minimumMobileVersion     = "0.0.1"
	recommendedAgentVersion  = "0.0.1"
	recommendedMobileVersion = "0.0.1"
)

const (
	startupTimeout = time.Minute
	offlineAfter   = 45 * time.Second
	revokeSweep    = 5 * time.Second
)

func serve(ctx context.Context, args []string) error {
	if len(args) != 0 {
		return errUsage
	}
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}
	log := logging.New(os.Stdout, cfg.LogLevel, cfg.LogFormat)
	slog.SetDefault(log)

	startCtx, cancel := context.WithTimeout(ctx, startupTimeout)
	defer cancel()
	pool, err := database.Open(startCtx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := database.Migrate(startCtx, pool, migrations.FS, log); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	box, err := secrets.LoadOrCreate(cfg.KeyFile)
	if err != nil {
		return err
	}
	if cfg.AdminRecovery {
		log.Warn("PATROLON_ADMIN_RECOVERY is on: the admin token can reset the password, turn it off afterwards")
	}
	if len(cfg.PublicURLs) == 0 {
		log.Warn("PATROLON_PUBLIC_URLS is empty, pairing QR codes carry no address")
	}

	hub := wshub.New(log)
	registry := &auth.Registry{DB: pool, Box: box, PublicURLs: cfg.PublicURLs}
	engine := &monitor.Service{
		DB: pool, Pub: hub, Log: log, OfflineAfter: offlineAfter,
		History:             time.Duration(cfg.HistoryDays) * 24 * time.Hour,
		BlockPrivateTargets: cfg.ChecksBlockPrivate,
		DomainLookup:        monitor.NewDomainLookup(),
		Thresholds: monitor.Thresholds{
			CPU: cfg.CPUPercent, Memory: cfg.MemoryPercent, Disk: cfg.DiskPercent,
			Pool: cfg.PoolPercent, DriveTemperature: cfg.DriveCelsius,
		},
	}
	notifier := notify.New(pool, box)
	notifier.RelayURL = cfg.RelayURL
	sessions := auth.NewSessions(registry, cfg.AdminToken)
	sessions.Passwords, sessions.Recovery = registry, cfg.AdminRecovery
	if status, err := sessions.AdminStatus(startCtx); err != nil {
		return fmt.Errorf("admin password: %w", err)
	} else if !status.PasswordSet && cfg.AdminToken == "" {
		log.Warn("PATROLON_ADMIN_TOKEN is empty and no password is set, the admin page is disabled")
	}
	streams := &api.API{DB: pool, Registry: registry, Monitor: engine, Notify: notifier, Hub: hub, Log: log, Version: version}

	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", cfg.HTTPAddr)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}

	// Jobs and connections stop together with the server, before the pool.
	runCtx, stop := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer stop()
	wg.Go(func() { engine.Run(runCtx) })
	wg.Go(func() { notifier.Run(runCtx, log) })
	wg.Go(func() {
		ticker := time.NewTicker(revokeSweep)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				hub.Shutdown()
				return
			case <-ticker.C:
				if err := streams.SweepRevoked(runCtx); err != nil && runCtx.Err() == nil {
					log.Error("revocation sweep", "error", err)
				}
			}
		}
	})

	router := httpapi.NewRouter(httpapi.Deps{
		Log: log, DB: pool, Registry: registry, Sessions: sessions,
		Streams: streams, Ingest: engine,
		Audit: func(ctx context.Context, action, ip string) {
			if err := store.Audit(ctx, pool, auth.KindAdmin, action, ip); err != nil {
				log.Error("audit log", "error", err)
			}
		}, TrustedProxies: cfg.TrustedProxies, Base: runCtx,
		Info: restapi.Info{
			Version:                  version,
			APIVersion:               envelope.Version,
			MinimumAgentVersion:      minimumAgentVersion,
			MinimumMobileVersion:     minimumMobileVersion,
			RecommendedAgentVersion:  recommendedAgentVersion,
			RecommendedMobileVersion: recommendedMobileVersion,
		},
	})
	return httpapi.Serve(ctx, l, router, cfg.ShutdownTimeout, log)
}
