package domaincheck

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"golang.org/x/net/html"
)

const (
	maxPage = 512 << 10
	maxIcon = 64 << 10
	// maxIconLinks is how many icons named by a page are tried.
	maxIconLinks = 4
)

var iconTypes = []string{"image/png", "image/jpeg", "image/webp", "image/gif", "image/x-icon"}

var errIcon = errors.New("icon not readable")

// icon reads the favicon of https://name/ as a data URI: what the page links to,
// or else /favicon.ico. Empty means the site has none; nil means it could not be
// told, so that what was known stays.
func (c *Client) icon(ctx context.Context, name string) *string {
	ctx, cancel := context.WithTimeout(ctx, stepTimeout)
	defer cancel()
	client := c.iconClient()
	page, body, status, err := fetch(ctx, client, "https://"+name+"/", maxPage)
	if err != nil {
		return nil
	}
	var links []string
	if status == http.StatusOK {
		links = iconLinks(page, body[:min(len(body), maxPage)])
	}
	unsure := status != http.StatusOK && !absent(status)
	for _, link := range append(links, page.ResolveReference(&url.URL{Path: "/favicon.ico"}).String()) {
		var data []byte
		if strings.HasPrefix(link, "data:") {
			data = dataURI(link)
		} else {
			_, got, status, err := fetch(ctx, client, link, maxIcon)
			switch {
			case err != nil || status != http.StatusOK && !absent(status):
				unsure = true
				continue
			case status == http.StatusOK:
				data = got
			}
		}
		if len(data) == 0 || len(data) > maxIcon {
			continue
		}
		if kind := http.DetectContentType(data); slices.Contains(iconTypes, kind) {
			out := "data:" + kind + ";base64," + base64.StdEncoding.EncodeToString(data)
			return &out
		}
	}
	if unsure {
		return nil
	}
	return new(string)
}

// absent says that there is nothing at an address, not only nothing for now.
func absent(status int) bool { return status == http.StatusNotFound || status == http.StatusGone }

// iconURL accepts https on its usual port without credentials.
func iconURL(u *url.URL) bool {
	return u.Scheme == "https" && u.User == nil && u.Hostname() != "" && (u.Port() == "" || u.Port() == "443")
}

// iconClient keeps no cookies and uses no proxy, which would connect to
// addresses that Dial cannot see.
func (c *Client) iconClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				// The final dot keeps the resolver from appending its search domains.
				host, port, err := net.SplitHostPort(address)
				if err != nil {
					return nil, err
				}
				if _, err := netip.ParseAddr(host); err != nil && !strings.HasSuffix(host, ".") {
					address = net.JoinHostPort(host+".", port)
				}
				return c.Dial(ctx, network, address)
			},
			DisableKeepAlives: true, MaxResponseHeaderBytes: 64 << 10,
			TLSClientConfig: &tls.Config{RootCAs: c.RootCAs, MinVersion: tls.VersionTLS12},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !iconURL(req.URL) || len(via) > 3 {
				return errors.New("redirect refused")
			}
			return nil
		},
	}
}

// fetch returns the final address, the status and at most limit+1 bytes of the
// body, so that a longer one can be told apart.
func fetch(ctx context.Context, client *http.Client, address string, limit int64) (*url.URL, []byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil || !iconURL(req.URL) {
		return nil, nil, 0, errIcon
	}
	res, err := client.Do(req) //nolint:gosec // addresses from outside, guarded by Dial
	if err != nil {
		return nil, nil, 0, errIcon
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return nil, nil, 0, errIcon
	}
	return res.Request.URL, body, res.StatusCode, nil
}

// iconLinks lists the usable icons a page names, favicons before touch icons.
func iconLinks(page *url.URL, body []byte) []string {
	base := page
	var icons, touch []string
	z := html.NewTokenizer(bytes.NewReader(body))
	for {
		kind := z.Next()
		if kind == html.ErrorToken {
			break
		}
		if kind != html.StartTagToken && kind != html.SelfClosingTagToken {
			continue
		}
		t := z.Token()
		attr := map[string]string{}
		for _, a := range t.Attr {
			attr[a.Key] = strings.TrimSpace(a.Val)
		}
		href := attr["href"]
		if href == "" || t.Data != "base" && t.Data != "link" {
			continue
		}
		rel := strings.Fields(strings.ToLower(attr["rel"]))
		isIcon := slices.Contains(rel, "icon")
		isTouch := slices.Contains(rel, "apple-touch-icon") || slices.Contains(rel, "apple-touch-icon-precomposed")
		if t.Data == "link" && (!isIcon && !isTouch || strings.EqualFold(attr["type"], "image/svg+xml")) {
			continue
		}
		if !strings.HasPrefix(href, "data:") {
			u, err := base.Parse(href)
			if err != nil || !iconURL(u) {
				continue
			}
			if t.Data == "base" {
				base = u
				continue
			}
			href = u.String()
		}
		switch {
		case t.Data != "link":
		case isIcon:
			icons = append(icons, href)
		default:
			touch = append(touch, href)
		}
	}
	all := append(icons, touch...)
	return all[:min(len(all), maxIconLinks)]
}

// dataURI decodes a data URI; nil when it is malformed or too long.
func dataURI(raw string) []byte {
	meta, data, ok := strings.Cut(strings.TrimPrefix(raw, "data:"), ",")
	// Percent encoding takes up to three characters for a byte.
	if !ok || len(data) > 3*maxIcon {
		return nil
	}
	data, err := url.PathUnescape(data)
	if err != nil {
		return nil
	}
	if !strings.HasSuffix(strings.ToLower(meta), ";base64") {
		return []byte(data)
	}
	data = strings.TrimRight(strings.Join(strings.Fields(data), ""), "=")
	out, err := base64.RawStdEncoding.DecodeString(data)
	if err != nil {
		return nil
	}
	return out
}
