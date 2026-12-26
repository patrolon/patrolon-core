// Package nut reads UPS units from a Network UPS Tools server. It only ever
// sends LIST UPS, LIST VAR and LOGOUT, so it cannot change anything. All that
// the server sends is untrusted.
package nut

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// Bounds of one session.
const (
	MaxUPS    = 32
	maxVars   = 500
	maxLine   = 4 << 10
	maxBytes  = 512 << 10
	maxString = 200
)

// Errors carry no text of the server except its error code.
var (
	ErrConnect  = errors.New("connection failed")
	ErrProtocol = errors.New("unexpected answer, is this a NUT server?")
)

// ServerError is an ERR answer.
type ServerError struct{ Code string }

func (e *ServerError) Error() string { return "server answered " + e.Code }

// UPS is one unit. Err is set when its variables could not be read, for
// instance while its driver is down.
type UPS struct {
	Name string
	Vars map[string]string
	Err  error
}

// A name is sent back in a command, so nothing else is accepted.
var (
	validName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	validCode = regexp.MustCompile(`^[A-Z0-9-]{1,64}$`)
)

type session struct {
	conn net.Conn
	r    *bufio.Reader
}

// Read returns every unit of the server at address. ctx bounds the session.
func Read(ctx context.Context, address string) ([]UPS, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, ErrConnect
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	s := &session{conn, bufio.NewReaderSize(io.LimitReader(conn, maxBytes), maxLine)}

	var units []UPS
	seen := map[string]bool{}
	err = s.list("UPS", "UPS", func(fields string) {
		name, _, _ := strings.Cut(fields, " ")
		if validName.MatchString(name) && !seen[name] && len(units) < MaxUPS {
			seen[name] = true
			units = append(units, UPS{Name: name})
		}
	})
	if err != nil {
		return nil, err
	}
	for i := range units {
		u := &units[i]
		u.Vars = map[string]string{}
		err := s.list("VAR "+u.Name, "VAR "+u.Name, func(fields string) {
			key, value, ok := strings.Cut(fields, " ")
			if v, quoted := unquote(value); ok && quoted && validName.MatchString(key) && len(u.Vars) < maxVars {
				u.Vars[key] = v
			}
		})
		var server *ServerError
		switch {
		case errors.As(err, &server):
			u.Err = server
		case err != nil:
			return nil, err
		}
	}
	_, _ = io.WriteString(conn, "LOGOUT\n")
	return units, nil
}

// list runs one LIST command and passes what follows prefix on every line.
func (s *session) list(what, prefix string, item func(string)) error {
	if _, err := io.WriteString(s.conn, "LIST "+what+"\n"); err != nil {
		return ErrConnect
	}
	begun := false
	for {
		raw, err := s.r.ReadSlice('\n')
		if err != nil {
			// Too long a line, too much data, a timeout or a closed connection.
			return ErrProtocol
		}
		line := strings.TrimRight(string(raw), "\r\n")
		switch {
		case !begun && strings.HasPrefix(line, "ERR "):
			code, _, _ := strings.Cut(line[4:], " ")
			if !validCode.MatchString(code) {
				return ErrProtocol
			}
			return &ServerError{code}
		case !begun:
			if line != "BEGIN LIST "+what {
				return ErrProtocol
			}
			begun = true
		case line == "END LIST "+what:
			return nil
		default:
			fields, ok := strings.CutPrefix(line, prefix+" ")
			if !ok {
				return ErrProtocol
			}
			item(fields)
		}
	}
}

// unquote reads a quoted value with backslash escapes, without control
// characters and clipped.
func unquote(s string) (string, bool) {
	s, ok := strings.CutPrefix(s, `"`)
	if !ok {
		return "", false
	}
	var out strings.Builder
	escaped := false
	for _, r := range strings.ToValidUTF8(s, "") {
		switch {
		case !escaped && r == '\\':
			escaped = true
			continue
		case !escaped && r == '"':
			return strings.TrimSpace(out.String()), true
		}
		escaped = false
		if !unicode.IsControl(r) && out.Len() < maxString {
			out.WriteRune(r)
		}
	}
	return "", false
}
