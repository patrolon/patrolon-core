package domaincheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
)

// Public services asked by default.
const (
	BootstrapURL = "https://data.iana.org/rdap/dns.json"
	WhoisRoot    = "whois.iana.org"
)

const (
	stepTimeout = 12 * time.Second
	maxText     = 200
	maxRecords  = 50
)

// Resolver is the part of net.Resolver that is used.
type Resolver interface {
	LookupIP(ctx context.Context, network, host string) ([]net.IP, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupNS(ctx context.Context, name string) ([]*net.NS, error)
}

// Client looks domains up. Every connection goes through Dial, which has to
// refuse addresses that must not be reached.
type Client struct {
	Dial     func(ctx context.Context, network, address string) (net.Conn, error)
	Resolver Resolver
	// RootCAs replaces the system roots for RDAP; tests only.
	RootCAs *x509.CertPool
	// Bootstrap replaces BootstrapURL.
	Bootstrap string

	mu         sync.Mutex
	services   map[string]string // top level domain to RDAP base url
	servicesAt time.Time
	fetching   chan struct{} // closed when the running fetch of services ends
	fetchErr   error
	failedAt   time.Time
	whois      map[string]string // top level domain to WHOIS server

	once   sync.Once
	client *http.Client
}

// Certificate is what port 443 of a name serves.
type Certificate struct {
	Expires time.Time
	Issuer  string
}

// Result is what one check could read. A nil field was not readable, which is
// different from an empty one.
type Result struct {
	Registration *Registration
	Certificate  *Certificate
	A, AAAA      []string
	MX, NS       []string
	// Icon is a data URI, empty when the site has none. It is optional, so a
	// failure to read it is no problem.
	Icon *string
	// Problems says what failed.
	Problems []string
}

// Lookup reads everything about a normalized name. It takes as long as its
// slowest part and no longer than ctx.
func (c *Client) Lookup(ctx context.Context, name string) Result {
	var r Result
	var regErr, certErr, dnsErr error
	var wg sync.WaitGroup
	wg.Go(func() { r.Registration, regErr = c.registration(ctx, Registered(name)) })
	wg.Go(func() { r.Certificate, certErr = c.certificate(ctx, name) })
	wg.Go(func() { dnsErr = c.records(ctx, name, &r) })
	wg.Go(func() { r.Icon = c.icon(ctx, name) })
	wg.Wait()
	for _, p := range []struct {
		what string
		err  error
	}{{"registration", regErr}, {"certificate", certErr}, {"dns", dnsErr}} {
		if p.err != nil {
			r.Problems = append(r.Problems, p.what+": "+Clean(p.err.Error()))
		}
	}
	return r
}

// certificate reads the certificate of name:443, also when it has expired or
// does not match. Nothing is sent after the handshake.
func (c *Client) certificate(ctx context.Context, name string) (*Certificate, error) {
	ctx, cancel := context.WithTimeout(ctx, stepTimeout)
	defer cancel()
	// The final dot keeps the resolver from appending its search domains.
	conn, err := c.Dial(ctx, "tcp", net.JoinHostPort(name+".", "443"))
	if err != nil {
		return nil, errors.New("port 443 is not reachable")
	}
	defer func() { _ = conn.Close() }()
	certs, err := peerCertificates(ctx, conn, name, c.RootCAs)
	if err != nil {
		return nil, err
	}
	issuer := certs[0].Issuer.CommonName
	if org := certs[0].Issuer.Organization; len(org) > 0 {
		issuer = strings.TrimSpace(org[0] + " " + issuer)
	}
	return &Certificate{Expires: certs[0].NotAfter.UTC(), Issuer: Clean(issuer)}, nil
}

// peerCertificates shakes hands with full verification. A certificate that
// fails it is returned too, by the verification error itself.
func peerCertificates(ctx context.Context, conn net.Conn, name string, roots *x509.CertPool) ([]*x509.Certificate, error) {
	secure := tls.Client(conn, &tls.Config{ServerName: name, RootCAs: roots, MinVersion: tls.VersionTLS12})
	var certs []*x509.Certificate
	var invalid *tls.CertificateVerificationError
	switch err := secure.HandshakeContext(ctx); {
	case err == nil:
		certs = secure.ConnectionState().PeerCertificates
	case errors.As(err, &invalid):
		certs = invalid.UnverifiedCertificates
	}
	if len(certs) == 0 {
		return nil, errors.New("no certificate on port 443")
	}
	return certs, nil
}

// records fills the DNS fields. An answer without records is an empty list; a
// failed query leaves the field nil.
func (c *Client) records(ctx context.Context, name string, r *Result) error {
	ctx, cancel := context.WithTimeout(ctx, stepTimeout)
	defer cancel()
	var failed []string
	list := func(kind string, values []string, err error) []string {
		var dnsErr *net.DNSError
		var addrErr *net.AddrError
		notFound := errors.As(err, &dnsErr) && dnsErr.IsNotFound ||
			// LookupIP answers so when there are addresses of the other family only.
			errors.As(err, &addrErr)
		if err != nil && len(values) == 0 && !notFound {
			failed = append(failed, kind)
			return nil
		}
		for i := range values {
			values[i] = Clean(values[i])
		}
		slices.Sort(values)
		values = slices.Compact(values)
		if values == nil {
			return []string{}
		}
		return values[:min(len(values), maxRecords)]
	}
	addresses := func(network, kind string) []string {
		ips, err := c.Resolver.LookupIP(ctx, network, name+".")
		var out []string
		for _, ip := range ips {
			out = append(out, ip.String())
		}
		return list(kind, out, err)
	}
	host := func(h string) string {
		if h == "." {
			return h // "no mail here"
		}
		return strings.ToLower(strings.TrimSuffix(h, "."))
	}
	r.A = addresses("ip4", "A")
	r.AAAA = addresses("ip6", "AAAA")
	mx, err := c.Resolver.LookupMX(ctx, Owned(name)+".")
	var values []string
	for _, m := range mx {
		values = append(values, host(m.Host))
	}
	r.MX = list("MX", values, err)
	ns, err := c.Resolver.LookupNS(ctx, Owned(name)+".")
	values = nil
	for _, n := range ns {
		values = append(values, host(n.Host))
	}
	r.NS = list("NS", values, err)
	if len(failed) > 0 {
		return errors.New("no answer for " + strings.Join(failed, ", "))
	}
	return nil
}

// Clean makes a text from outside safe to store and show.
func Clean(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\t' || r == '\n' || r == '\r':
			return ' '
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	runes := []rune(strings.TrimSpace(s))
	return string(runes[:min(len(runes), maxText)])
}
