package domaincheck

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

const pngBytes = "\x89PNG\r\n\x1a\nxxxx"

func TestIcon(t *testing.T) {
	ico := "\x00\x00\x01\x00rest"
	dataPNG := "data:image/png;base64," + base64.StdEncoding.EncodeToString([]byte(pngBytes))
	var page, favicon string
	pageStatus, faviconStatus := http.StatusOK, http.StatusOK
	web := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			t.Error("credentials sent")
		}
		switch r.URL.Path {
		case "/":
			http.SetCookie(w, &http.Cookie{Name: "s", Value: "1", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			w.WriteHeader(pageStatus)
			_, _ = io.WriteString(w, page)
		case "/favicon.ico":
			w.WriteHeader(faviconStatus)
			_, _ = io.WriteString(w, favicon)
		case "/a/i.png":
			_, _ = io.WriteString(w, pngBytes)
		case "/big.png":
			_, _ = io.WriteString(w, pngBytes+strings.Repeat("x", maxIcon))
		case "/i.svg":
			w.Header().Set("Content-Type", "image/png")
			_, _ = io.WriteString(w, `<svg xmlns="http://www.w3.org/2000/svg"/>`)
		case "/down":
			w.WriteHeader(http.StatusBadGateway)
		case "/out":
			http.Redirect(w, r, "http://example.com/a/i.png", http.StatusFound)
		case "/userinfo":
			http.Redirect(w, r, "https://u:p@example.com/a/i.png", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(web.Close)
	roots := x509.NewCertPool()
	roots.AddCert(web.Certificate())
	var dialed []string
	c := &Client{RootCAs: roots, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		dialed = append(dialed, address)
		return (&net.Dialer{}).DialContext(ctx, network, web.Listener.Addr().String())
	}}
	link := func(rel, href string) string { return `<link rel="` + rel + `" href="` + href + `">` }
	icoURI := "data:image/x-icon;base64," + base64.StdEncoding.EncodeToString([]byte(ico))
	unsure := "unsure"
	for _, tc := range []struct {
		name, page, favicon       string
		pageStatus, faviconStatus int
		want                      string
	}{
		{"linked", `<base href="/a/">` + link("Shortcut Icon", "i.png"), ico, 200, 200, dataPNG},
		{"touch", link("apple-touch-icon", "/a/i.png"), "", 200, 404, dataPNG},
		{"fallback", "<p>", ico, 200, 200, icoURI},
		{"unusable links", link("icon", "/big.png") + link("icon", "/i.svg") + link("icon", "http://example.com/a/i.png") +
			link("icon", "https://example.com:8443/a/i.png"), ico, 200, 200, icoURI},
		{"redirects refused", link("icon", "/out") + link("icon", "/userinfo"), "", 200, 404, unsure},
		{"data", link("icon", dataPNG), "", 200, 404, dataPNG},
		{"data svg", link("icon", "data:image/png,%3Csvg/%3E"), "", 200, 404, ""},
		{"none", "<p>", "<html>", 200, 200, ""},
		{"beyond the page limit", strings.Repeat(" ", maxPage) + link("icon", "/a/i.png"), "", 200, 404, ""},
		{"server error", link("icon", "/down"), "", 200, 404, unsure},
		{"refused page", "", "", 403, 404, unsure},
		{"missing page", "", ico, 404, 200, icoURI},
		{"too large", "", pngBytes + strings.Repeat("x", maxIcon), 200, 200, ""},
	} {
		page, favicon, pageStatus, faviconStatus = tc.page, tc.favicon, tc.pageStatus, tc.faviconStatus
		got := unsure
		if icon := c.icon(t.Context(), "example.com"); icon != nil {
			got = *icon
		}
		if got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
	slices.Sort(dialed)
	if got := slices.Compact(dialed); !slices.Equal(got, []string{"example.com.:443"}) {
		t.Errorf("dialed %q", got)
	}
	c.Dial = func(context.Context, string, string) (net.Conn, error) { return nil, errIcon }
	if c.icon(t.Context(), "example.com") != nil {
		t.Error("unreachable site is not unsure")
	}
}
