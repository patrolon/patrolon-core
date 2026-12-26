package nut

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/patrolon/patrolon-core/src/internal/nut/nuttest"
)

func read(t *testing.T, address string) ([]UPS, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	return Read(ctx, address)
}

func TestRead(t *testing.T) {
	s := nuttest.New(t)
	s.Units(map[string]map[string]string{"apc": {"ups.status": "OL CHRG", "device.model": `Back-UPS \"XS\" 950`}})
	units, err := read(t, s.Addr)
	if err != nil || len(units) != 1 || units[0].Name != "apc" || units[0].Err != nil {
		t.Fatalf("units = %+v, %v", units, err)
	}
	if got := units[0].Vars["device.model"]; got != `Back-UPS "XS" 950` {
		t.Errorf("model = %q", got)
	}
	deadline := time.Now().Add(time.Second)
	for len(s.Commands()) < 3 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := s.Commands(); !slices.Equal(got, []string{"LIST UPS", "LIST VAR apc", "LOGOUT"}) {
		t.Errorf("commands = %q", got)
	}
}

func TestUntrustedAnswers(t *testing.T) {
	s := nuttest.New(t)
	// Names that could smuggle a command are never sent back.
	s.Reply("LIST UPS", "BEGIN LIST UPS\nUPS a;b \"x\"\nUPS \"q \"x\"\nUPS ok \"x\"\nUPS ok \"again\"\nUPS stale \"x\"\nEND LIST UPS\n")
	s.Reply("LIST VAR ok", "BEGIN LIST VAR ok\nVAR ok a \"1\x1b[31m\"\nVAR ok b unquoted\nVAR ok c \""+strings.Repeat("x", 3000)+"\"\nEND LIST VAR ok\n")
	s.Reply("LIST VAR stale", "ERR DATA-STALE\n")
	units, err := read(t, s.Addr)
	if err != nil || len(units) != 2 {
		t.Fatalf("units = %+v, %v", units, err)
	}
	if v := units[0].Vars; v["a"] != "1[31m" || v["b"] != "" || len(v["c"]) != maxString {
		t.Errorf("vars = %q", v)
	}
	var server *ServerError
	if !errors.As(units[1].Err, &server) || server.Code != "DATA-STALE" {
		t.Errorf("stale = %v", units[1].Err)
	}

	for name, answer := range map[string]string{
		"not nut":       "HTTP/1.1 400 Bad Request\n",
		"endless line":  "BEGIN LIST UPS\nUPS " + strings.Repeat("a", 2*maxLine) + "\n",
		"endless list":  "BEGIN LIST UPS\n" + strings.Repeat("UPS a \""+strings.Repeat("d", 1000)+"\"\n", 600),
		"bad code":      "ERR <script>\n",
		"never answers": "",
	} {
		s.Reply("LIST UPS", answer)
		if _, err := read(t, s.Addr); !errors.Is(err, ErrProtocol) {
			t.Errorf("%s = %v", name, err)
		}
	}
	s.Reply("LIST UPS", "ERR ACCESS-DENIED\n")
	if _, err := read(t, s.Addr); err == nil || err.Error() != "server answered ACCESS-DENIED" {
		t.Errorf("denied = %v", err)
	}

	var many strings.Builder
	many.WriteString("BEGIN LIST UPS\n")
	for i := range MaxUPS + 5 {
		name := "u" + strings.Repeat("x", i)
		many.WriteString("UPS " + name + " \"d\"\n")
		s.Reply("LIST VAR "+name, "BEGIN LIST VAR "+name+"\nEND LIST VAR "+name+"\n")
	}
	s.Reply("LIST UPS", many.String()+"END LIST UPS\n")
	if units, err := read(t, s.Addr); err != nil || len(units) != MaxUPS {
		t.Errorf("many = %d units, %v", len(units), err)
	}
}

func TestNoServer(t *testing.T) {
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := l.Addr().String()
	_ = l.Close()
	if _, err := read(t, address); !errors.Is(err, ErrConnect) {
		t.Errorf("err = %v", err)
	}
}
