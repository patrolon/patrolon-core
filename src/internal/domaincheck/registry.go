package domaincheck

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/patrolon/patrolon-protocol/clientmsg"
)

const (
	maxBootstrap = 1 << 20
	maxRDAP      = 1 << 20
	maxWhois     = 128 << 10
	bootstrapAge = 24 * time.Hour
	// bootstrapRetry is how long a failed fetch of the list is remembered.
	bootstrapRetry = time.Minute
)

// Registration is what the registry says. Expires is zero when it publishes no
// date.
type Registration struct {
	Registrar string
	Expires   time.Time
	Source    clientmsg.DomainExpirySource
}

// registration asks RDAP and, without an expiry date from it, WHOIS.
func (c *Client) registration(ctx context.Context, name string) (*Registration, error) {
	rdapCtx, cancel := context.WithTimeout(ctx, stepTimeout)
	defer cancel()
	first, rdapErr := c.rdap(rdapCtx, name)
	if rdapErr == nil && !first.Expires.IsZero() {
		return first, nil
	}
	whoisCtx, cancelWhois := context.WithTimeout(ctx, stepTimeout)
	defer cancelWhois()
	second, err := c.askWhois(whoisCtx, name)
	switch {
	case err == nil && (!second.Expires.IsZero() || rdapErr != nil):
		return second, nil
	case rdapErr == nil:
		return first, nil
	}
	return nil, err
}

// get reads a JSON document over https, following only https redirects.
func (c *Client) get(ctx context.Context, url string, limit int64, into any) error {
	c.once.Do(func() {
		c.client = &http.Client{
			// No proxy: it would connect to addresses that Dial cannot see.
			Transport: &http.Transport{
				DialContext: c.Dial, DisableKeepAlives: true, MaxResponseHeaderBytes: 64 << 10,
				TLSClientConfig: &tls.Config{RootCAs: c.RootCAs, MinVersion: tls.VersionTLS12},
			},
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if req.URL.Scheme != "https" || len(via) > 3 {
					return errors.New("redirect refused")
				}
				return nil
			},
		}
	})
	if !strings.HasPrefix(url, "https://") {
		return errors.New("not an https url")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return errors.New("invalid url")
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	res, err := c.client.Do(req) //nolint:gosec // public registries, guarded by Dial
	if err != nil {
		return errors.New("request failed")
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return errors.New("refused: " + http.StatusText(res.StatusCode))
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || int64(len(data)) > limit || json.Unmarshal(data, into) != nil {
		return errors.New("unreadable answer")
	}
	return nil
}

// base returns the RDAP service of a top level domain, empty when it has none.
// One fetch of the list runs at a time, and callers wait no longer than ctx.
func (c *Client) base(ctx context.Context, tld string) (string, error) {
	c.mu.Lock()
	fresh := c.services != nil && time.Since(c.servicesAt) < bootstrapAge
	if !fresh && c.fetching == nil && time.Since(c.failedAt) >= bootstrapRetry {
		c.fetching = make(chan struct{})
		// The others wait for it too, so it does not end with this caller.
		go c.fetchServices(context.WithoutCancel(ctx), c.fetching)
	}
	done := c.fetching
	// An old list beats waiting for a new one.
	if c.services != nil || done == nil {
		defer c.mu.Unlock()
		if c.services == nil {
			return "", c.fetchErr
		}
		return c.services[tld], nil
	}
	c.mu.Unlock()
	select {
	case <-done:
	case <-ctx.Done():
		return "", errors.New("RDAP service list: timed out")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.services == nil {
		return "", c.fetchErr
	}
	return c.services[tld], nil
}

func (c *Client) fetchServices(ctx context.Context, done chan struct{}) {
	ctx, cancel := context.WithTimeout(ctx, stepTimeout)
	defer cancel()
	url := c.Bootstrap
	if url == "" {
		url = BootstrapURL
	}
	var doc struct {
		Services [][][]string `json:"services"`
	}
	err := c.get(ctx, url, maxBootstrap, &doc)
	services := map[string]string{}
	for _, s := range doc.Services {
		if len(s) != 2 {
			continue
		}
		for _, base := range s[1] {
			if !strings.HasPrefix(base, "https://") {
				continue
			}
			for _, t := range s[0] {
				services[strings.ToLower(t)] = strings.TrimSuffix(base, "/") + "/"
			}
			break
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	defer close(done)
	c.fetching = nil
	if err != nil {
		c.fetchErr, c.failedAt = err, time.Now()
		return
	}
	c.services, c.servicesAt = services, time.Now()
}

type entity struct {
	Roles    []string `json:"roles"`
	VCard    []any    `json:"vcardArray"`
	Entities []entity `json:"entities"`
}

// registrar finds the name of the entity with that role.
func registrar(entities []entity, depth int) string {
	for _, e := range entities {
		for _, role := range e.Roles {
			if role != "registrar" || len(e.VCard) < 2 {
				continue
			}
			props, _ := e.VCard[1].([]any)
			for _, p := range props {
				if f, ok := p.([]any); ok && len(f) > 3 && f[0] == "fn" {
					name, _ := f[3].(string)
					return Clean(name)
				}
			}
		}
		if depth < 3 {
			if name := registrar(e.Entities, depth+1); name != "" {
				return name
			}
		}
	}
	return ""
}

func (c *Client) rdap(ctx context.Context, name string) (*Registration, error) {
	base, err := c.base(ctx, name[strings.LastIndex(name, ".")+1:])
	if err != nil {
		return nil, err
	}
	if base == "" {
		return nil, errors.New("no RDAP service")
	}
	var doc struct {
		Events []struct {
			Action string `json:"eventAction"`
			Date   string `json:"eventDate"`
		} `json:"events"`
		Entities []entity `json:"entities"`
	}
	if err := c.get(ctx, base+"domain/"+name, maxRDAP, &doc); err != nil {
		return nil, err
	}
	r := &Registration{Registrar: registrar(doc.Entities, 0), Source: clientmsg.DomainExpiryRDAP}
	for _, e := range doc.Events {
		if e.Action == "expiration" {
			r.Expires = parseDate(e.Date)
		}
	}
	return r, nil
}

// query sends one line to a WHOIS server. The line is a validated name, so it
// cannot hold a second query.
func (c *Client) query(ctx context.Context, server, line string) (string, error) {
	conn, err := c.Dial(ctx, "tcp", net.JoinHostPort(server, "43"))
	if err != nil {
		return "", errors.New("WHOIS server is not reachable")
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return "", err
		}
	}
	if _, err := io.WriteString(conn, line+"\r\n"); err != nil {
		return "", errors.New("WHOIS request failed")
	}
	data, err := io.ReadAll(io.LimitReader(conn, maxWhois))
	if err != nil {
		return "", errors.New("WHOIS answer failed")
	}
	return string(data), nil
}

// whoisServer asks IANA which server knows the names of a top level domain.
func (c *Client) whoisServer(ctx context.Context, name string) (string, error) {
	tld := name[strings.LastIndex(name, ".")+1:]
	c.mu.Lock()
	server := c.whois[tld]
	c.mu.Unlock()
	if server != "" {
		return server, nil
	}
	answer, err := c.query(ctx, WhoisRoot, name)
	if err != nil {
		return "", err
	}
	server = field(answer, "refer")
	if server == "" {
		server = field(answer, "whois")
	}
	// The referral is data from outside: only a plain host name is dialed.
	if server, err = Normalize(server); err != nil {
		return "", errors.New("no WHOIS server")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.whois == nil {
		c.whois = map[string]string{}
	}
	c.whois[tld] = server
	return server, nil
}

func (c *Client) askWhois(ctx context.Context, name string) (*Registration, error) {
	server, err := c.whoisServer(ctx, name)
	if err != nil {
		return nil, err
	}
	answer, err := c.query(ctx, server, name)
	if err != nil {
		return nil, err
	}
	r := parseWhois(answer)
	// Refusals, rate limits and unknown names carry neither.
	if r.Expires.IsZero() && r.Registrar == "" && !strings.Contains(strings.ToLower(answer), name) {
		return nil, errors.New("WHOIS gave no registration")
	}
	return &r, nil
}

// label splits "Expires on..............: value" into "expires on" and value.
func label(line string) (string, string) {
	key, value, ok := strings.Cut(line, ":")
	if !ok {
		return "", ""
	}
	key = strings.TrimRight(strings.TrimSpace(key), ". \t")
	return strings.ToLower(key), strings.TrimSpace(value)
}

// field is the first value with that label.
func field(answer, name string) string {
	for line := range strings.Lines(answer) {
		if key, value := label(line); key == name && value != "" {
			return value
		}
	}
	return ""
}

var expiryLabels = []string{
	"registry expiry date", "registrar registration expiration date", "expires on",
	"expiry date", "expiration date", "expiration time", "paid-till", "expires", "expire", "renewal date",
}

func parseWhois(answer string) Registration {
	r := Registration{Source: clientmsg.DomainExpiryWHOIS}
	for _, want := range expiryLabels {
		if r.Expires = parseDate(field(answer, want)); !r.Expires.IsZero() {
			break
		}
	}
	// "Registrar:" with the name on the same line, on the next one (.uk) or
	// as a block with "Organization Name" (.tr).
	block := false
	for line := range strings.Lines(answer) {
		text := strings.TrimSpace(line)
		key, value := label(text)
		if block {
			if key == "organization name" && value != "" {
				r.Registrar = Clean(value)
				break
			}
			if key == "" && text != "" {
				name, _, _ := strings.Cut(text, "[")
				r.Registrar = Clean(name)
				break
			}
			if text == "" || strings.HasPrefix(text, "**") {
				break
			}
			continue
		}
		if key == "registrar" || key == "** registrar" {
			if value != "" {
				r.Registrar = Clean(value)
				break
			}
			block = true
		}
	}
	return r
}

var dateLayouts = []string{
	time.RFC3339, "2006-01-02T15:04:05Z0700", "2006-01-02T15:04:05", "2006-01-02 15:04:05",
	"2006-01-02", "2006-Jan-02", "02-Jan-2006", "2006.01.02", "02.01.2006", "2006/01/02",
}

// parseDate returns the zero time for anything it does not know.
func parseDate(s string) time.Time {
	s = strings.TrimSuffix(strings.TrimSpace(s), ".")
	first, _, _ := strings.Cut(s, " ")
	for _, v := range []string{s, first} {
		for _, layout := range dateLayouts {
			if t, err := time.Parse(layout, v); err == nil && t.Year() > 1985 && t.Year() < 2200 {
				return t.UTC()
			}
		}
	}
	return time.Time{}
}
