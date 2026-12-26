// Package nuttest is a fake NUT server for tests.
package nuttest

import (
	"bufio"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
)

// Server answers each command line with what Reply returns.
type Server struct {
	Addr string

	mu       sync.Mutex
	replies  map[string]string
	commands []string
}

// New starts a server that knows no unit.
func New(t testing.TB) *Server {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Addr: l.Addr().String(), replies: map[string]string{}}
	s.Units(map[string]map[string]string{})
	var wg sync.WaitGroup
	t.Cleanup(func() {
		_ = l.Close()
		wg.Wait()
	})
	wg.Go(func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			wg.Go(func() { s.serve(conn) })
		}
	})
	return s
}

func (s *Server) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	lines := bufio.NewScanner(conn)
	for lines.Scan() {
		s.mu.Lock()
		s.commands = append(s.commands, lines.Text())
		reply, ok := s.replies[lines.Text()]
		s.mu.Unlock()
		if !ok {
			reply = "ERR UNKNOWN-COMMAND\n"
		}
		if _, err := io.WriteString(conn, reply); err != nil {
			return
		}
	}
}

// Reply sets the raw answer to a command.
func (s *Server) Reply(command, answer string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.replies[command] = answer
}

// Units replaces the units and their variables.
func (s *Server) Units(units map[string]map[string]string) {
	var list strings.Builder
	list.WriteString("BEGIN LIST UPS\n")
	for name, vars := range units {
		list.WriteString("UPS " + name + " \"test \\\"unit\\\"\"\n")
		var out strings.Builder
		out.WriteString("BEGIN LIST VAR " + name + "\n")
		for k, v := range vars {
			out.WriteString("VAR " + name + " " + k + " \"" + v + "\"\n")
		}
		out.WriteString("END LIST VAR " + name + "\n")
		s.Reply("LIST VAR "+name, out.String())
	}
	list.WriteString("END LIST UPS\n")
	s.Reply("LIST UPS", list.String())
}

// Commands returns every line received so far.
func (s *Server) Commands() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.commands)
}
