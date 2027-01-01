package domaincheck

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/patrolon/patrolon-protocol/clientmsg"
)

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{
		"Example.COM.": "example.com", " www.example.co.uk ": "www.example.co.uk",
		"çiçek.com.tr": "xn--iek-1lab.com.tr", "x.duckdns.org": "x.duckdns.org", "github.io": "github.io",
	} {
		if got, err := Normalize(in); err != nil || got != want {
			t.Errorf("%q = %q, %v", in, got, err)
		}
	}
	for _, in := range []string{
		"", "localhost", "com", "co.uk", "nas.local", "10.0.0.1", "::1", "[::1]", "example.com:443",
		"https://example.com", "example.com/x", "a@example.com", "exa mple.com", "example.com\r\nfoo",
		"-a.com", "a_b.com", "a..com", "*.example.com", strings.Repeat("a", 64) + ".com",
	} {
		if got, err := Normalize(in); err == nil {
			t.Errorf("%q accepted as %q", in, got)
		}
	}
	if got := Registered("a.b.example.co.uk"); got != "example.co.uk" {
		t.Error(got)
	}
	if Registered("x.duckdns.org") != "duckdns.org" || Owned("x.duckdns.org") != "x.duckdns.org" {
		t.Error("private suffix")
	}
}

func TestParseWhois(t *testing.T) {
	day := time.Date(2027, 8, 22, 0, 0, 0, 0, time.UTC)
	for answer, registrar := range map[string]string{
		"Domain Name: X\r\nRegistrar: Example, Inc.\r\nRegistry Expiry Date: 2027-08-22T00:00:00Z\r\n":                                                                                "Example, Inc.",
		"** Registrar:\nNIC Handle\t: abc1\nOrganization Name\t: Örnek A.Ş.\n\n** Additional Info:\nCreated on..............: 2001-Aug-23.\nExpires on..............: 2027-Aug-22.\n": "Örnek A.Ş.",
		"    Registrar:\n        Example Ltd [Tag = EX]\n    Relevant dates:\n        Expiry date:  22-Aug-2027\n":                                                                    "Example Ltd",
		"registrar:     RU-CENTER\npaid-till:     2027-08-22T00:00:00Z\n":                                                                                                             "RU-CENTER",
	} {
		got := parseWhois(answer)
		if got.Registrar != registrar || !got.Expires.Equal(day) {
			t.Errorf("%q = %+v", answer, got)
		}
	}
	if got := parseWhois("Domain: x.de\nStatus: connect\n"); !got.Expires.IsZero() {
		t.Error("date from nowhere")
	}
	if got := Clean("a\x1b[31m\u202eb\x00\n" + strings.Repeat("ş", 500)); strings.ContainsAny(got, "\x1b\u202e\x00\n") || len([]rune(got)) != maxText {
		t.Errorf("clean = %q", got)
	}
}

type fakeResolver struct{ fail bool }

var errNotFound = &net.DNSError{Err: "no such host", IsNotFound: true}

func (f fakeResolver) LookupIP(_ context.Context, network, _ string) ([]net.IP, error) {
	if network == "ip6" {
		return nil, &net.AddrError{Err: "no suitable address found"}
	}
	return []net.IP{net.ParseIP("93.184.216.34")}, nil
}

func (f fakeResolver) LookupMX(context.Context, string) ([]*net.MX, error) {
	if f.fail {
		return nil, errors.New("timeout")
	}
	return nil, errNotFound
}

func (f fakeResolver) LookupNS(_ context.Context, name string) ([]*net.NS, error) {
	if name != "example.com." && name != "example.io." {
		return nil, errNotFound
	}
	return []*net.NS{{Host: "NS2.example.net."}, {Host: "ns1.example.net."}}, nil
}

// listen serves one line based protocol on a local port.
func listen(t *testing.T, answer func(line string) string) string {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(conn).ReadString('\n')
			_, _ = io.WriteString(conn, answer(strings.TrimRight(line, "\r\n")))
			_ = conn.Close()
		}
	}()
	return l.Addr().String()
}

// expiredCert serves TLS with a certificate that ran out.
func expiredCert(t *testing.T, notAfter time.Time) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA", Organization: []string{"Test"}},
		NotBefore: notAfter.Add(-time.Hour), NotAfter: notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{ //nolint:gosec // test server
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			_ = conn.(*tls.Conn).HandshakeContext(t.Context())
			_ = conn.Close()
		}
	}()
	return l.Addr().String()
}

func TestLookup(t *testing.T) {
	notAfter := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	web := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dns.json":
			_, _ = io.WriteString(w, `{"services":[[["com"],["https://example.com/rdap/"]],[["net"],["http://example.com/"]]]}`)
		case "/rdap/domain/example.com":
			_, _ = io.WriteString(w, `{"events":[{"eventAction":"expiration","eventDate":"2030-05-06T07:08:09Z"}],
				"entities":[{"roles":["registrar"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Reg\u0007 Inc"]]]}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(web.Close)
	var queries []string
	root := listen(t, func(line string) string {
		queries = append(queries, line)
		return "refer:        whois.nic.io\n"
	})
	registry := listen(t, func(string) string {
		return "Registrar: Io Registrar\nRegistry Expiry Date: 2031-01-01T00:00:00Z\n"
	})
	cert := expiredCert(t, notAfter)
	roots := x509.NewCertPool()
	roots.AddCert(web.Certificate())
	c := &Client{
		Resolver: fakeResolver{}, RootCAs: roots, Bootstrap: "https://example.com/dns.json",
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			to, ok := map[string]string{
				"example.com.:443": web.Listener.Addr().String(), "example.com:443": web.Listener.Addr().String(), "whois.iana.org:43": root,
				"whois.nic.io:43": registry, "example.io.:443": cert,
			}[address]
			if !ok {
				return nil, errors.New("unexpected " + address)
			}
			return (&net.Dialer{}).DialContext(ctx, network, to)
		},
	}

	r := c.Lookup(t.Context(), "example.io")
	if r.Registration == nil || r.Registration.Source != clientmsg.DomainExpiryWHOIS ||
		r.Registration.Expires.Year() != 2031 || r.Registration.Registrar != "Io Registrar" {
		t.Fatalf("registration = %+v, %v", r.Registration, r.Problems)
	}
	if r.Certificate == nil || !r.Certificate.Expires.Equal(notAfter) || r.Certificate.Issuer != "Test Test CA" {
		t.Fatalf("certificate = %+v, %v", r.Certificate, r.Problems)
	}
	if !slices.Equal(r.NS, []string{"ns1.example.net", "ns2.example.net"}) || r.AAAA == nil || len(r.AAAA) != 0 ||
		r.MX == nil || len(r.A) != 1 || len(r.Problems) != 0 {
		t.Fatalf("records = %+v", r)
	}
	if !slices.Equal(queries, []string{"example.io"}) {
		t.Fatalf("queries = %q", queries)
	}

	// The certificate of the fake RDAP server stands for the one of the name.
	reg, err := c.registration(t.Context(), "example.com")
	if err != nil || reg.Source != clientmsg.DomainExpiryRDAP || reg.Registrar != "Reg Inc" || reg.Expires.Year() != 2030 {
		t.Fatalf("rdap = %+v, %v", reg, err)
	}

	c.Resolver = fakeResolver{fail: true}
	c.Dial = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("unreachable") }
	r = c.Lookup(t.Context(), "sub.example.org")
	if r.Registration != nil || r.Certificate != nil || r.MX != nil || len(r.Problems) != 3 {
		t.Fatalf("failures = %+v", r)
	}
}

func TestBadReferral(t *testing.T) {
	for _, refer := range []string{"127.0.0.1", "localhost", "evil.example.com:80", "[::1]"} {
		root := listen(t, func(string) string { return "refer: " + refer + "\n" })
		c := &Client{Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, root)
		}}
		if server, err := c.whoisServer(t.Context(), "example.io"); err == nil {
			t.Errorf("referred to %q", server)
		}
	}
}

// Redirects leave https only through another https url.
func TestRedirectToHTTPRefused(t *testing.T) {
	web := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/", http.StatusFound)
	}))
	t.Cleanup(web.Close)
	roots := x509.NewCertPool()
	roots.AddCert(web.Certificate())
	var dialed []string
	c := &Client{RootCAs: roots, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		dialed = append(dialed, address)
		return (&net.Dialer{}).DialContext(ctx, network, web.Listener.Addr().String())
	}}
	if err := c.get(t.Context(), "https://example.com/", maxRDAP, new(any)); err == nil || len(dialed) != 1 {
		t.Fatalf("err = %v, dialed = %v", err, dialed)
	}
}

// The service list is fetched once for all callers, who wait no longer than
// their context, and a failure is remembered for a while.
func TestBootstrapFetch(t *testing.T) {
	var dials atomic.Int32
	release := make(chan struct{})
	c := &Client{Dial: func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		<-release
		return nil, errors.New("unreachable")
	}}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			if _, err := c.base(ctx, "com"); err == nil {
				t.Error("no error while the list is missing")
			}
		})
	}
	wg.Wait()
	close(release)
	for range 3 {
		if _, err := c.base(t.Context(), "com"); err == nil {
			t.Fatal("no error after a failed fetch")
		}
	}
	if n := dials.Load(); n != 1 {
		t.Fatalf("fetched %d times", n)
	}
}
