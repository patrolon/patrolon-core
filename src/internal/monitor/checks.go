package monitor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/patrolon/patrolon-protocol/clientmsg"
	"github.com/patrolon/patrolon-protocol/domain"

	"github.com/patrolon/patrolon-core/src/internal/incident"
	"github.com/patrolon/patrolon-core/src/internal/store"
)

// Check types.
const (
	CheckHTTP = "http"
	CheckTCP  = "tcp"
)

const (
	maxChecks = 200
	// Every check can run at once, so silent targets delay no other check.
	checkWorkers = maxChecks
)

// Addresses that lead to the machine's own surroundings: link local ranges,
// which hold the metadata services of clouds, and the few outside them.
var blockedTargets = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("100.100.100.200/32"),
	netip.MustParsePrefix("168.63.129.16/32"), // Azure WireServer
	netip.MustParsePrefix("192.0.0.192/32"),   // Oracle Cloud metadata
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
	netip.MustParsePrefix("fd00:ec2::254/128"),
}

// Addresses refused only in strict mode: this machine and private networks.
var privateTargets = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
}

// IPv6 ranges that carry an IPv4 address, which is judged like the address
// itself.
var (
	sixToFour      = netip.MustParsePrefix("2002::/16")
	ipv4Compatible = netip.MustParsePrefix("::/96")
	nat64          = netip.MustParsePrefix("64:ff9b::/96")
	localNAT64     = netip.MustParsePrefix("64:ff9b:1::/48")
)

var errBlockedTarget = errors.New("target address is not allowed")

// embedded returns the IPv4 addresses that an IPv6 address may stand for.
func embedded(addr netip.Addr) []netip.Addr {
	b := addr.As16()
	v4 := func(i, j, k, l int) netip.Addr { return netip.AddrFrom4([4]byte{b[i], b[j], b[k], b[l]}) }
	switch {
	case sixToFour.Contains(addr):
		return []netip.Addr{v4(2, 3, 4, 5)}
	case nat64.Contains(addr), ipv4Compatible.Contains(addr) && addr != netip.IPv6Loopback():
		return []netip.Addr{v4(12, 13, 14, 15)}
	case localNAT64.Contains(addr):
		if [6]byte(b[6:12]) == [6]byte{} {
			return []netip.Addr{v4(12, 13, 14, 15)}
		}
		// The translator's prefix length is unknown, so every place RFC 6052
		// allows for /48 to /96 is read. A leading zero is not an address.
		return slices.DeleteFunc(
			[]netip.Addr{v4(6, 7, 9, 10), v4(7, 9, 10, 11), v4(9, 10, 11, 12), v4(12, 13, 14, 15)},
			func(a netip.Addr) bool { return a.As4()[0] == 0 })
	}
	return nil
}

func refused(addr netip.Addr, blockPrivate bool) bool {
	addr = addr.Unmap().WithZone("")
	contains := func(p netip.Prefix) bool { return p.Contains(addr) }
	if slices.ContainsFunc(blockedTargets, contains) || blockPrivate && slices.ContainsFunc(privateTargets, contains) {
		return true
	}
	return slices.ContainsFunc(embedded(addr), func(a netip.Addr) bool { return refused(a, blockPrivate) })
}

// blocked judges a target as configured.
func blocked(host string, blockPrivate bool) bool {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false // a name; what it resolves to is judged when dialing
	}
	return refused(addr, blockPrivate)
}

// checkDialer judges every connection after name resolution, which also covers
// redirects and names that change their address.
func checkDialer(blockPrivate bool) *net.Dialer {
	return &net.Dialer{
		ControlContext: func(_ context.Context, _, address string, _ syscall.RawConn) error {
			// Here the host must be an address; anything else is refused.
			ap, err := netip.ParseAddrPort(address)
			if err != nil || refused(ap.Addr(), blockPrivate) {
				return errBlockedTarget
			}
			return nil
		},
	}
}

type definition struct {
	Target          string `json:"target"`
	IntervalSeconds int    `json:"intervalSeconds"`
	TimeoutSeconds  int    `json:"timeoutSeconds"`
	ExpectedStatus  int    `json:"expectedStatus,omitempty"`
}

func validCheck(c *clientmsg.Check, blockPrivate bool) error {
	c.Name, c.Target = strings.TrimSpace(c.Name), strings.TrimSpace(c.Target)
	if c.IntervalSeconds == 0 {
		c.IntervalSeconds = 60
	}
	if c.TimeoutSeconds == 0 {
		c.TimeoutSeconds = min(10, c.IntervalSeconds)
	}
	switch {
	case c.Name == "" || len(c.Name) > 200:
		return store.Invalid("name is required")
	case len(c.Target) > 2048:
		return store.Invalid("target is too long")
	case c.IntervalSeconds < 10 || c.IntervalSeconds > 86400:
		return store.Invalid("intervalSeconds must be 10 to 86400")
	case c.TimeoutSeconds < 1 || c.TimeoutSeconds > 60 || c.TimeoutSeconds > c.IntervalSeconds:
		return store.Invalid("timeoutSeconds must be 1 to 60 and within the interval")
	case c.ExpectedStatus != 0 && (c.ExpectedStatus < 100 || c.ExpectedStatus > 599):
		return store.Invalid("expectedStatus is not an HTTP status")
	}
	switch c.Type {
	case CheckHTTP:
		u, err := url.Parse(c.Target)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
			return store.Invalid("target must be an http(s) url without credentials")
		}
		if blocked(u.Hostname(), blockPrivate) {
			return store.Invalid("%s", errBlockedTarget)
		}
	case CheckTCP:
		host, port, err := net.SplitHostPort(c.Target)
		n, perr := strconv.Atoi(port)
		if err != nil || perr != nil || host == "" || n < 1 || n > 65535 {
			return store.Invalid("target must be host:port")
		}
		if blocked(host, blockPrivate) {
			return store.Invalid("%s", errBlockedTarget)
		}
	default:
		return store.Invalid("type must be http or tcp")
	}
	return nil
}

func definitionOf(c clientmsg.Check) definition {
	return definition{c.Target, c.IntervalSeconds, c.TimeoutSeconds, c.ExpectedStatus}
}

func scanCheck(row pgx.CollectableRow) (clientmsg.Check, error) {
	var c clientmsg.Check
	var d definition
	err := row.Scan(&c.ID, &c.Name, &c.Type, &d, &c.Enabled)
	c.Target, c.IntervalSeconds, c.TimeoutSeconds, c.ExpectedStatus = d.Target, d.IntervalSeconds, d.TimeoutSeconds, d.ExpectedStatus
	return c, err
}

// Checks lists the configured checks.
func (s *Service) Checks(ctx context.Context) ([]clientmsg.Check, error) {
	rows, err := s.DB.Query(ctx, `SELECT id::text, name, kind, definition, enabled FROM checks WHERE app_id IS NULL ORDER BY created_at LIMIT 1000`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanCheck)
}

// SaveCheck creates a check when ID is empty and updates it otherwise. The
// health checks of apps are not reachable through it.
func (s *Service) SaveCheck(ctx context.Context, c clientmsg.Check) (clientmsg.Check, error) {
	if err := validCheck(&c, s.BlockPrivateTargets); err != nil {
		return c, err
	}
	if c.ID != "" {
		if err := store.ParseID(c.ID); err != nil {
			return c, err
		}
	}
	err := s.inTx(ctx, func(tx pgx.Tx, out *changes) error {
		return s.writeCheck(ctx, tx, &c, "", out)
	})
	return c, err
}

// writeCheck stores a check and its resource, whose external id is the check id.
// appID is the app whose health check it is, empty for a check of the user.
func (s *Service) writeCheck(ctx context.Context, tx pgx.Tx, c *clientmsg.Check, appID string, out *changes) error {
	if c.ID == "" {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('checks', 0))`); err != nil {
			return err
		}
		// Health checks count too: there is one worker for each allowed check.
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM checks`).Scan(&count); err != nil {
			return err
		}
		if count >= maxChecks {
			return store.Invalid("at most %d checks, including the health checks of apps", maxChecks)
		}
		if err := tx.QueryRow(ctx, `INSERT INTO checks (name, kind, definition, enabled, app_id)
			VALUES ($1, $2, $3, $4, nullif($5, '')::uuid) RETURNING id::text`,
			c.Name, c.Type, definitionOf(*c), c.Enabled, appID).Scan(&c.ID); err != nil {
			return err
		}
	} else {
		tag, err := tx.Exec(ctx, `UPDATE checks SET name = $2, kind = $3, definition = $4, enabled = $5, next_run_at = now()
			WHERE id = $1 AND app_id IS NOT DISTINCT FROM nullif($6, '')::uuid`,
			c.ID, c.Name, c.Type, definitionOf(*c), c.Enabled, appID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return store.ErrNotFound
		}
	}
	r := domain.Resource{
		Kind: domain.KindCheck, ExternalID: c.ID, Name: c.Name, Status: domain.StatusUnknown,
		Attributes: map[string]string{"type": c.Type, "target": c.Target},
	}
	if _, err := upsertResource(ctx, tx, &r); err != nil {
		return err
	}
	out.add(clientmsg.ResourceUpserted, r)
	// Changing or pausing a check ends what it reported before.
	return s.observe(ctx, tx, resourceTarget(fpCheck, "", r.ID), "",
		incident.Signal{At: time.Now(), Obs: incident.Cancel}, out)
}

// DeleteCheck removes a check of the user and its resource.
func (s *Service) DeleteCheck(ctx context.Context, id string) error {
	if err := store.ParseID(id); err != nil {
		return err
	}
	return s.inTx(ctx, func(tx pgx.Tx, out *changes) error {
		var managed bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM checks WHERE id = $1 AND app_id IS NOT NULL)`, id).
			Scan(&managed); err != nil {
			return err
		}
		if managed {
			return store.ErrNotFound
		}
		return s.removeCheck(ctx, tx, id, out)
	})
}

func (s *Service) removeCheck(ctx context.Context, tx pgx.Tx, id string, out *changes) error {
	tag, err := tx.Exec(ctx, `DELETE FROM checks WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	var resourceID string
	if err := tx.QueryRow(ctx, `UPDATE resources SET removed_at = now()
		WHERE host_id IS NULL AND kind = 'check' AND external_id = $1 RETURNING id::text`, id).Scan(&resourceID); err != nil {
		return err
	}
	out.add(clientmsg.ResourceRemoved, clientmsg.IDRequest{ID: resourceID})
	return s.observe(ctx, tx, resourceTarget(fpCheck, "", resourceID), "",
		incident.Signal{At: time.Now(), Obs: incident.Cancel}, out)
}

// probe returns nil when the target answers as expected.
func probe(ctx context.Context, c clientmsg.Check, blockPrivate bool) error {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(c.TimeoutSeconds)*time.Second)
	defer cancel()
	dialer := checkDialer(blockPrivate)
	if c.Type == CheckTCP {
		conn, err := dialer.DialContext(ctx, "tcp", c.Target)
		if err != nil {
			return errors.New("connection failed")
		}
		return conn.Close()
	}
	// Every run opens a new connection so that it tests reachability. No proxy:
	// it would connect to addresses that the dialer cannot see.
	client := &http.Client{Transport: &http.Transport{
		DisableKeepAlives: true, DialContext: dialer.DialContext, MaxResponseHeaderBytes: 64 << 10,
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Target, nil)
	if err != nil {
		return errors.New("invalid url")
	}
	res, err := client.Do(req) //nolint:gosec // probing configured targets is the feature
	if err != nil {
		return errors.New("request failed")
	}
	defer func() { _ = res.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1<<16))
	ok := res.StatusCode < 400
	if c.ExpectedStatus != 0 {
		ok = res.StatusCode == c.ExpectedStatus
	}
	if !ok {
		return fmt.Errorf("status %d", res.StatusCode)
	}
	return nil
}

// runCheck probes once and records the result.
func (s *Service) runCheck(ctx context.Context, c clientmsg.Check) error {
	start := time.Now()
	probeErr := probe(ctx, c, s.BlockPrivateTargets)
	latency := time.Since(start)
	if ctx.Err() != nil {
		return nil // shutting down, not a failure of the target
	}
	var resourceID string
	err := s.inTx(ctx, func(tx pgx.Tx, out *changes) error {
		status := domain.StatusHealthy
		sig := incident.Signal{At: time.Now(), Obs: incident.Good}
		if probeErr != nil {
			status = domain.StatusDown
			sig.Obs, sig.Severity, sig.Title = incident.Bad, domain.SeverityCritical, c.Name+" check failed: "+probeErr.Error()
		}
		r := domain.Resource{Kind: domain.KindCheck, ExternalID: c.ID}
		err := tx.QueryRow(ctx, `SELECT id::text, name, status, attributes FROM resources
			WHERE host_id IS NULL AND kind = 'check' AND external_id = $1 AND removed_at IS NULL FOR UPDATE`, c.ID).
			Scan(&r.ID, &r.Name, &r.Status, &r.Attributes)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // deleted while running
		}
		if err != nil {
			return err
		}
		resourceID = r.ID
		if r.Status != status {
			r.Status = status
			if _, err := tx.Exec(ctx, `UPDATE resources SET status = $2 WHERE id = $1`, r.ID, string(status)); err != nil {
				return err
			}
			out.add(clientmsg.ResourceUpserted, r)
		}
		return s.observe(ctx, tx, resourceTarget(fpCheck, "", r.ID), "", sig, out)
	})
	if err != nil || resourceID == "" {
		return err
	}
	values := map[string]float64{"up": 1, "latencyMs": float64(latency.Microseconds()) / 1000}
	if probeErr != nil {
		values = map[string]float64{"up": 0}
	}
	return s.writeSamples(ctx, []domain.MetricSample{{EntityID: resourceID, At: start, Values: values}})
}

// claimDue schedules the next run of at most limit due checks and returns them.
func (s *Service) claimDue(ctx context.Context, limit int) ([]clientmsg.Check, error) {
	rows, err := s.DB.Query(ctx, `UPDATE checks SET next_run_at = now() + make_interval(secs => (definition->>'intervalSeconds')::int)
		WHERE id IN (SELECT id FROM checks WHERE enabled AND next_run_at <= now()
			ORDER BY next_run_at LIMIT $1 FOR UPDATE SKIP LOCKED)
		RETURNING id::text, name, kind, definition, enabled`, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanCheck)
}

// runChecks starts due checks on a fixed number of workers until ctx is
// cancelled. A slow target only occupies its own worker.
func (s *Service) runChecks(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()
	slots := make(chan struct{}, checkWorkers)
	every(ctx, time.Second, func() {
		free := cap(slots) - len(slots)
		if free == 0 {
			return
		}
		due, err := s.claimDue(ctx, free)
		if err != nil {
			if ctx.Err() == nil {
				s.Log.Error("schedule checks", "error", err)
			}
			return
		}
		for _, c := range due {
			slots <- struct{}{}
			wg.Go(func() {
				defer func() { <-slots }()
				if err := s.runCheck(ctx, c); err != nil && ctx.Err() == nil {
					s.Log.Error("check", "checkId", c.ID, "error", err)
				}
			})
		}
	})
}
