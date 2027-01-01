// Package domaincheck reads what is publicly known about a domain name: its
// registration, the certificate on port 443 and its DNS records.
package domaincheck

import (
	"errors"
	"net/netip"
	"strings"
	"unicode"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

// ErrName is returned for anything that is not a domain name.
var ErrName = errors.New("not a domain name")

// Normalize returns the lower case punycode form of a domain name. It accepts
// no address, scheme, port or path.
func Normalize(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 1024 || strings.ContainsFunc(raw, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || strings.ContainsRune(`/\:@?#%[]`, r)
	}) {
		return "", ErrName
	}
	name, err := idna.Lookup.ToASCII(raw)
	if err != nil {
		return "", ErrName
	}
	name = strings.TrimSuffix(name, ".")
	labels := strings.Split(name, ".")
	if len(name) > 253 || len(labels) < 2 {
		return "", ErrName
	}
	for _, l := range labels {
		if !validLabel(l) {
			return "", ErrName
		}
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return "", ErrName
	}
	// The ending must be one of the public registries, and not the whole name.
	if Registered(name) == "" {
		return "", ErrName
	}
	return name, nil
}

func validLabel(l string) bool {
	if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for _, c := range []byte(l) {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// Registered is the part of a name that a public registry knows, such as
// "example.co.uk"; empty when there is none.
func Registered(name string) string {
	suffix, icann := publicsuffix.PublicSuffix(name)
	// Private suffixes such as "github.io" are not registries.
	for !icann {
		_, rest, ok := strings.Cut(suffix, ".")
		if !ok {
			return ""
		}
		suffix, icann = publicsuffix.PublicSuffix(rest)
	}
	rest, ok := strings.CutSuffix(name, "."+suffix)
	if !ok {
		return ""
	}
	return rest[strings.LastIndex(rest, ".")+1:] + "." + suffix
}

// Owned is the part of a name that belongs to whoever uses it. Unlike
// Registered it honors private suffixes, so "x.duckdns.org" stays as it is.
func Owned(name string) string {
	if owned, err := publicsuffix.EffectiveTLDPlusOne(name); err == nil {
		return owned
	}
	return Registered(name)
}
