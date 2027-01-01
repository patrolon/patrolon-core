package monitor

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/patrolon/patrolon-protocol/clientmsg"
	"github.com/patrolon/patrolon-protocol/domain"

	"github.com/patrolon/patrolon-core/src/internal/domaincheck"
	"github.com/patrolon/patrolon-core/src/internal/incident"
	"github.com/patrolon/patrolon-core/src/internal/store"
)

const (
	maxDomains       = 100
	maxDomainChanges = 200
	// maxDomainIconBytes bounds all icons together: domains.list returns them in
	// one message.
	maxDomainIconBytes = 4 << 20
	maxSuggestions     = 200
	domainWorkers      = 4
	domainInterval     = 12 * time.Hour
	refreshGap         = 10 * time.Minute
	domainTimeout      = 40 * time.Second
	// A claimed check that records nothing is due again after this.
	domainLease = 5 * time.Minute
	// rdapHold is how long an RDAP date outlasts WHOIS answers.
	rdapHold = 7 * 24 * time.Hour
	// A refresh blocks its connection, which has to answer pings meanwhile.
	refreshTimeout = 8 * time.Second

	expiryWarning  = 30 * 24 * time.Hour
	expiryCritical = 7 * 24 * time.Hour
	// changeHold is how long the incident of a changed record stays open.
	changeHold = 24 * time.Hour
)

// Fingerprint prefixes of domains; the rest is a domain id.
const (
	fpDomainExpiry    = "domexpiry"
	fpDomainCert      = "domcert"
	fpDomainNS        = "domns"
	fpDomainMX        = "dommx"
	fpDomainRegistrar = "domregistrar"
)

var domainPrefixes = []string{fpDomainExpiry, fpDomainCert, fpDomainNS, fpDomainMX, fpDomainRegistrar}

var domainChangeRule = incident.Rule{OpenStreak: 1, RecoverStreak: 1, ResolveDelay: changeHold}

// DomainLookup reads what is publicly known about a domain.
type DomainLookup interface {
	Lookup(ctx context.Context, name string) domaincheck.Result
}

// NewDomainLookup asks the public services. Names and referrals come from
// outside, so private and local addresses are always refused.
func NewDomainLookup() *domaincheck.Client {
	return &domaincheck.Client{Dial: checkDialer(true).DialContext, Resolver: net.DefaultResolver}
}

// facts is what is kept of the checks. A nil list was never read.
type facts struct {
	Registrar string `json:"registrar,omitempty"`
	// Registrars per source, because sources spell names differently.
	Registrars map[clientmsg.DomainExpirySource]string `json:"registrars,omitempty"`
	Expires    *time.Time                              `json:"expires,omitempty"`
	Source     clientmsg.DomainExpirySource            `json:"source,omitempty"`
	// The last date of each source: changes are seen within one.
	Dates       map[clientmsg.DomainExpirySource]time.Time `json:"dates,omitempty"`
	RDAPAt      *time.Time                                 `json:"rdapAt,omitempty"`
	CertExpires *time.Time                                 `json:"certExpires,omitempty"`
	CertIssuer  string                                     `json:"certIssuer,omitempty"`
	A           []string                                   `json:"a"`
	AAAA        []string                                   `json:"aaaa"`
	MX          []string                                   `json:"mx"`
	NS          []string                                   `json:"ns"`
	Problem     string                                     `json:"problem,omitempty"`
	Icon        string                                     `json:"icon,omitempty"`
}

type domainRow struct {
	ID, Name  string
	Manual    *time.Time
	Facts     facts
	CheckedAt *time.Time
}

const domainCols = `id::text, name, manual_expiry, facts, checked_at`

func scanDomain(r pgx.CollectableRow) (d domainRow, err error) {
	err = r.Scan(&d.ID, &d.Name, &d.Manual, &d.Facts, &d.CheckedAt)
	return d, err
}

// expiry is the published date, or else the one entered by hand.
func (d domainRow) expiry() (*time.Time, clientmsg.DomainExpirySource) {
	if d.Facts.Expires != nil {
		return d.Facts.Expires, d.Facts.Source
	}
	if d.Manual != nil {
		return d.Manual, clientmsg.DomainExpiryManual
	}
	return nil, ""
}

func (d domainRow) view(now time.Time) clientmsg.Domain {
	f := d.Facts
	out := clientmsg.Domain{
		ID: d.ID, Name: d.Name, Status: domain.StatusHealthy, Registrar: f.Registrar,
		CertExpiresAt: f.CertExpires, CertIssuer: f.CertIssuer,
		A: f.A, AAAA: f.AAAA, MX: f.MX, NS: f.NS, CheckedAt: d.CheckedAt, Problem: f.Problem, Icon: f.Icon,
	}
	out.ExpiresAt, out.Source = d.expiry()
	within := func(t *time.Time, span time.Duration) bool { return t != nil && t.Sub(now) <= span }
	switch {
	case d.CheckedAt == nil:
		out.Status = domain.StatusUnknown
	case within(out.ExpiresAt, 0) || within(f.CertExpires, 0):
		out.Status = domain.StatusDown
	case within(out.ExpiresAt, expiryWarning) || within(f.CertExpires, certWarning) ||
		f.A != nil && f.AAAA != nil && len(f.A)+len(f.AAAA) == 0:
		out.Status = domain.StatusDegraded
	}
	return out
}

func domainByID(ctx context.Context, db store.DB, id, lock string) (domainRow, error) {
	rows, err := db.Query(ctx, `SELECT `+domainCols+` FROM domains WHERE id = $1 `+lock, id)
	if err != nil {
		return domainRow{}, err
	}
	d, err := pgx.CollectExactlyOneRow(rows, scanDomain)
	if errors.Is(err, pgx.ErrNoRows) {
		return d, store.ErrNotFound
	}
	return d, err
}

// Domains lists the watched domains by name.
func (s *Service) Domains(ctx context.Context) ([]clientmsg.Domain, error) {
	rows, err := s.DB.Query(ctx, `SELECT `+domainCols+` FROM domains ORDER BY name`)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, scanDomain)
	now := time.Now()
	out := make([]clientmsg.Domain, 0, len(list))
	icons := 0
	for _, d := range list {
		v := d.view(now)
		if icons+len(v.Icon) > maxDomainIconBytes {
			v.Icon = ""
		}
		icons += len(v.Icon)
		out = append(out, v)
	}
	return out, err
}

// DomainHistory lists the changes of a domain, newest first.
func (s *Service) DomainHistory(ctx context.Context, id string) ([]clientmsg.DomainChange, error) {
	if err := store.ParseID(id); err != nil {
		return nil, err
	}
	if _, err := domainByID(ctx, s.DB, id, ""); err != nil {
		return nil, err
	}
	rows, err := s.DB.Query(ctx, `SELECT at, field, before, after FROM domain_changes
		WHERE domain_id = $1 ORDER BY id DESC`, id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (c clientmsg.DomainChange, err error) {
		err = r.Scan(&c.At, &c.Field, &c.Before, &c.After)
		return c, err
	})
}

// SaveDomain adds a domain, or changes the manual date of the one with the id.
func (s *Service) SaveDomain(ctx context.Context, req clientmsg.DomainRequest) (clientmsg.Domain, error) {
	var none clientmsg.Domain
	var manual *time.Time
	if req.ExpiresOn != "" {
		t, err := time.Parse(time.DateOnly, req.ExpiresOn)
		if err != nil || t.Year() < 1985 || t.Year() > 2200 {
			return none, store.Invalid("expiresOn must be a date as YYYY-MM-DD")
		}
		manual = &t
	}
	var name string
	if req.ID == "" || req.Name != "" {
		var err error
		if name, err = domaincheck.Normalize(req.Name); err != nil {
			return none, store.Invalid("name must be a domain name such as example.com")
		}
	}
	if req.ID != "" {
		if err := store.ParseID(req.ID); err != nil {
			return none, err
		}
	}
	var saved domainRow
	err := s.inTx(ctx, func(tx pgx.Tx, out *changes) error {
		var old domainRow
		if req.ID == "" {
			// One add at a time, so that the limit holds.
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('domains', 0))`); err != nil {
				return err
			}
			var count int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM domains`).Scan(&count); err != nil {
				return err
			}
			if count >= maxDomains {
				return store.Invalid("at most %d domains", maxDomains)
			}
			rows, err := tx.Query(ctx, `INSERT INTO domains (name, manual_expiry) VALUES ($1, $2)
				RETURNING `+domainCols, name, manual)
			if err != nil {
				return err
			}
			saved, err = pgx.CollectExactlyOneRow(rows, scanDomain)
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				return store.Invalid("this domain is already watched")
			}
			if err != nil {
				return err
			}
		} else {
			before, err := domainByID(ctx, tx, req.ID, "FOR UPDATE")
			if err != nil {
				return err
			}
			if name != "" && name != before.Name {
				return store.Invalid("the name of a domain cannot change")
			}
			if _, err := tx.Exec(ctx, `UPDATE domains SET manual_expiry = $2 WHERE id = $1`, req.ID, manual); err != nil {
				return err
			}
			saved = before
			saved.Manual = manual
			old = before
		}
		if err := s.judgeDomain(ctx, tx, saved, old, time.Now(), out); err != nil {
			return err
		}
		out.add(clientmsg.DomainsChanged, nil)
		return nil
	})
	if err != nil {
		return none, err
	}
	return saved.view(time.Now()), nil
}

// RemoveDomain stops watching a domain and ends its incidents.
func (s *Service) RemoveDomain(ctx context.Context, id string) error {
	if err := store.ParseID(id); err != nil {
		return err
	}
	return s.inTx(ctx, func(tx pgx.Tx, out *changes) error {
		tag, err := tx.Exec(ctx, `DELETE FROM domains WHERE id = $1`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return store.ErrNotFound
		}
		for _, prefix := range domainPrefixes {
			if err := s.observe(ctx, tx, domainTarget(prefix, id), "",
				incident.Signal{At: time.Now(), Obs: incident.Cancel}, out); err != nil {
				return err
			}
		}
		out.add(clientmsg.DomainsChanged, nil)
		return nil
	})
}

func domainTarget(prefix, id string) target {
	return target{fingerprint: prefix + ":" + id, prefix: prefix}
}

// judgeDomain opens and closes the expiry incidents. before is what was judged
// the last time.
func (s *Service) judgeDomain(ctx context.Context, tx pgx.Tx, d, before domainRow, now time.Time, out *changes) error {
	expires, _ := d.expiry()
	expired, _ := before.expiry()
	for _, c := range []struct {
		prefix, what      string
		at, last          *time.Time
		warning, critical time.Duration
	}{
		{fpDomainExpiry, "registration", expires, expired, expiryWarning, expiryCritical},
		{fpDomainCert, "certificate", d.Facts.CertExpires, before.Facts.CertExpires, certWarning, certCritical},
	} {
		// A later day ends what the old date reported, so a renewal close to the
		// limit does not keep the old severity.
		if c.at != nil && c.last != nil && c.at.After(*c.last) && day(*c.at) != day(*c.last) {
			if err := s.observe(ctx, tx, domainTarget(c.prefix, d.ID), "",
				incident.Signal{At: now, Obs: incident.Cancel}, out); err != nil {
				return err
			}
		}
		sig := incident.Signal{At: now, Obs: incident.Good}
		switch {
		case c.at == nil:
			sig.Obs = incident.Cancel
		case c.at.Sub(now) <= c.warning:
			sig.Obs, sig.Severity = incident.Bad, domain.SeverityWarning
			verb := " expires on "
			if c.at.Sub(now) <= c.critical {
				sig.Severity = domain.SeverityCritical
			}
			if !c.at.After(now) {
				verb = " expired on "
			}
			sig.Title = d.Name + " " + c.what + verb + c.at.UTC().Format(time.DateOnly)
		}
		if err := s.observe(ctx, tx, domainTarget(c.prefix, d.ID), "", sig, out); err != nil {
			return err
		}
	}
	return nil
}

// sameName compares registrar names without spelling differences.
func sameName(a, b string) bool {
	key := func(s string) string {
		return strings.Map(func(r rune) rune {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				return unicode.ToLower(r)
			}
			return -1
		}, s)
	}
	return key(a) == key(b)
}

func day(t time.Time) string { return t.UTC().Format(time.DateOnly) }

// merge adds what a check read to the stored facts and returns the changes.
// What could not be read keeps its old value.
func merge(old facts, r domaincheck.Result, now time.Time) (facts, []clientmsg.DomainChange) {
	f := old
	var changed []clientmsg.DomainChange
	add := func(field string, before, after []string) {
		changed = append(changed, clientmsg.DomainChange{Field: field, Before: before, After: after})
	}
	date := func(t time.Time) []string { return []string{t.UTC().Format(time.RFC3339)} }
	if reg := r.Registration; reg != nil {
		if reg.Registrar != "" {
			if before := old.Registrars[reg.Source]; before != "" && !sameName(before, reg.Registrar) {
				add("registrar", []string{before}, []string{reg.Registrar})
			}
			f.Registrar = reg.Registrar
			f.Registrars = map[clientmsg.DomainExpirySource]string{reg.Source: reg.Registrar}
			for source, name := range old.Registrars {
				if source != reg.Source {
					f.Registrars[source] = name
				}
			}
		}
		if !reg.Expires.IsZero() {
			before, seen := old.Dates[reg.Source]
			if seen && day(before) != day(reg.Expires) {
				add("expiresAt", date(before), date(reg.Expires))
			}
			f.Dates = map[clientmsg.DomainExpirySource]time.Time{}
			maps.Copy(f.Dates, old.Dates)
			f.Dates[reg.Source] = reg.Expires
			if reg.Source == clientmsg.DomainExpiryRDAP {
				f.RDAPAt = &now
			}
			// A short RDAP outage must not swap in the date WHOIS has.
			held := reg.Source == clientmsg.DomainExpiryWHOIS && old.Source == clientmsg.DomainExpiryRDAP &&
				old.RDAPAt != nil && now.Sub(*old.RDAPAt) < rdapHold
			if !held {
				expires := reg.Expires
				f.Expires, f.Source = &expires, reg.Source
			}
		}
	}
	if c := r.Certificate; c != nil {
		if old.CertIssuer != "" && c.Issuer != "" && old.CertIssuer != c.Issuer {
			add("certIssuer", []string{old.CertIssuer}, []string{c.Issuer})
		}
		expires := c.Expires
		f.CertExpires, f.CertIssuer = &expires, c.Issuer
	}
	for _, l := range []struct {
		field     string
		old, read []string
		into      *[]string
	}{
		{"a", old.A, r.A, &f.A},
		{"aaaa", old.AAAA, r.AAAA, &f.AAAA},
		{"mx", old.MX, r.MX, &f.MX},
		{"ns", old.NS, r.NS, &f.NS},
	} {
		if l.read == nil {
			continue
		}
		if l.old != nil && !slices.Equal(l.old, l.read) {
			add(l.field, l.old, l.read)
		}
		*l.into = l.read
	}
	// The icon is decoration: its changes are not recorded.
	if r.Icon != nil {
		f.Icon = *r.Icon
	}
	f.Problem = domaincheck.Clean(strings.Join(r.Problems, "; "))
	return f, changed
}

// changeTitles are the changes that open an incident.
var changeTitles = map[string]struct{ prefix, title string }{
	"ns":        {fpDomainNS, " name servers changed"},
	"mx":        {fpDomainMX, " mail servers changed"},
	"registrar": {fpDomainRegistrar, " registrar changed"},
}

// checkDomain looks a domain up and records the outcome.
func (s *Service) checkDomain(ctx context.Context, id, name string, timeout time.Duration) error {
	lookupCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	result := s.DomainLookup.Lookup(lookupCtx, name)
	if ctx.Err() != nil {
		return nil // shutting down
	}
	return s.inTx(ctx, func(tx pgx.Tx, out *changes) error {
		d, err := domainByID(ctx, tx, id, "FOR UPDATE")
		if errors.Is(err, store.ErrNotFound) {
			return nil // removed while running
		}
		if err != nil {
			return err
		}
		now := time.Now()
		before := d
		f, changed := merge(d.Facts, result, now)
		d.Facts, d.CheckedAt = f, &now
		if _, err := tx.Exec(ctx, `UPDATE domains SET facts = $2, checked_at = $3,
			next_check_at = now() + make_interval(secs => $4) WHERE id = $1`, id, f, now, domainInterval.Seconds()); err != nil {
			return err
		}
		for _, c := range changed {
			if c.Before == nil {
				c.Before = []string{}
			}
			if _, err := tx.Exec(ctx, `INSERT INTO domain_changes (domain_id, field, before, after) VALUES ($1, $2, $3, $4)`,
				id, c.Field, c.Before, c.After); err != nil {
				return err
			}
			// Each field has its own limit: rotating addresses push out nothing else.
			if _, err := tx.Exec(ctx, `DELETE FROM domain_changes WHERE domain_id = $1 AND field = $2 AND id <= (
				SELECT id FROM domain_changes WHERE domain_id = $1 AND field = $2 ORDER BY id DESC OFFSET $3 LIMIT 1)`,
				id, c.Field, maxDomainChanges); err != nil {
				return err
			}
			kind, ok := changeTitles[c.Field]
			if !ok {
				continue
			}
			// Bad opens it; Good starts the time after which it closes by itself.
			for _, sig := range []incident.Signal{
				{At: now, Obs: incident.Bad, Severity: domain.SeverityWarning, Title: d.Name + kind.title},
				{At: now, Obs: incident.Good},
			} {
				if err := s.observe(ctx, tx, domainTarget(kind.prefix, id), "", sig, out); err != nil {
					return err
				}
			}
		}
		out.add(clientmsg.DomainsChanged, nil)
		return s.judgeDomain(ctx, tx, d, before, now, out)
	})
}

// RefreshDomain checks a domain now, unless it was checked a short while ago.
// It returns the record either way.
func (s *Service) RefreshDomain(ctx context.Context, id string) (clientmsg.Domain, error) {
	var none clientmsg.Domain
	if err := store.ParseID(id); err != nil {
		return none, err
	}
	d, err := domainByID(ctx, s.DB, id, "")
	if err != nil {
		return none, err
	}
	if s.DomainLookup != nil {
		tag, err := s.DB.Exec(ctx, `UPDATE domains SET started_at = now(), next_check_at = now() + make_interval(secs => $2)
			WHERE id = $1 AND (started_at IS NULL OR started_at <= now() - make_interval(secs => $3))`,
			id, domainLease.Seconds(), refreshGap.Seconds())
		if err != nil {
			return none, err
		}
		if tag.RowsAffected() > 0 {
			// The check is kept even when the client goes away.
			if err := s.checkDomain(context.WithoutCancel(ctx), id, d.Name, refreshTimeout); err != nil {
				return none, err
			}
			if d, err = domainByID(ctx, s.DB, id, ""); err != nil {
				return none, err
			}
		}
	}
	return d.view(time.Now()), nil
}

type dueDomain struct{ ID, Name string }

// claimDomains leases due domains and returns them; recording the check
// schedules the next one.
func (s *Service) claimDomains(ctx context.Context, limit int) ([]dueDomain, error) {
	rows, err := s.DB.Query(ctx, `UPDATE domains SET started_at = now(), next_check_at = now() + make_interval(secs => $2)
		WHERE id IN (SELECT id FROM domains WHERE next_check_at <= now()
			ORDER BY next_check_at LIMIT $1 FOR UPDATE SKIP LOCKED)
		RETURNING id::text, name`, limit, domainLease.Seconds())
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[dueDomain])
}

// runDomains checks due domains on a few workers until ctx is cancelled.
func (s *Service) runDomains(ctx context.Context) {
	if s.DomainLookup == nil {
		return
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	slots := make(chan struct{}, domainWorkers)
	every(ctx, time.Second, func() {
		free := cap(slots) - len(slots)
		if free == 0 {
			return
		}
		due, err := s.claimDomains(ctx, free)
		if err != nil {
			if ctx.Err() == nil {
				s.Log.Error("schedule domain checks", "error", err)
			}
			return
		}
		for _, d := range due {
			slots <- struct{}{}
			wg.Go(func() {
				defer func() { <-slots }()
				if err := s.checkDomain(ctx, d.ID, d.Name, domainTimeout); err != nil && ctx.Err() == nil {
					s.Log.Error("domain check", "domainId", d.ID, "error", err)
				}
			})
		}
	})
}

// DomainSuggestions lists the domains behind known urls that are not watched.
func (s *Service) DomainSuggestions(ctx context.Context) ([]clientmsg.DomainSuggestion, error) {
	known := map[string]bool{}
	rows, err := s.DB.Query(ctx, `SELECT name FROM domains`)
	if err != nil {
		return nil, err
	}
	var raw string
	if _, err := pgx.ForEachRow(rows, []any{&raw}, func() error {
		known[domaincheck.Owned(raw)] = true
		return nil
	}); err != nil {
		return nil, err
	}
	rows, err = s.DB.Query(ctx, `SELECT url FROM apps
		UNION SELECT attributes->>'url' FROM resources
		WHERE kind = 'route' AND removed_at IS NULL AND attributes->>'url' <> ''`)
	if err != nil {
		return nil, err
	}
	var names []string
	if _, err := pgx.ForEachRow(rows, []any{&raw}, func() error {
		// The urls come partly from agents and are judged like typed ones.
		target, err := appURL(raw)
		if err != nil {
			return nil //nolint:nilerr // an unusable url suggests nothing
		}
		name, err := domaincheck.Normalize(hostname(target))
		if err != nil {
			return nil //nolint:nilerr // addresses and local names
		}
		if owned := domaincheck.Owned(name); !known[owned] {
			known[owned] = true
			names = append(names, owned)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	slices.Sort(names)
	var out []clientmsg.DomainSuggestion
	for _, n := range names[:min(len(names), maxSuggestions)] {
		out = append(out, clientmsg.DomainSuggestion{Name: n})
	}
	return out, nil
}

func hostname(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Hostname()
}
