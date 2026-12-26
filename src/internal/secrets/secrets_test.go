package secrets

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"
)

func TestBox(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "master.key")
	box, err := LoadOrCreate(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode = %v, %v", info.Mode(), err)
	}

	sealed := box.Seal([]byte("token"), "a")
	if bytes.Contains(sealed, []byte("token")) || bytes.Equal(sealed, box.Seal([]byte("token"), "a")) {
		t.Fatal("ciphertext leaks or repeats a nonce")
	}

	again, err := LoadOrCreate(path)
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := again.Open(sealed, "a"); err != nil || string(plain) != "token" {
		t.Fatalf("Open = %q, %v", plain, err)
	}
	if _, err := again.Open(sealed, "b"); err == nil {
		t.Error("opened with the wrong purpose")
	}
	if !box.IdentityKey().Equal(again.IdentityKey()) || !ed25519.Verify(box.IdentityKey(), []byte("m"), again.Sign([]byte("m"))) {
		t.Error("identity changed across restarts")
	}
	sealed[len(sealed)-1] ^= 1
	if _, err := again.Open(sealed, "a"); err == nil {
		t.Error("opened a tampered value")
	}
}
