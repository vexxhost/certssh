//go:build windows

package session

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/vexxhost/certssh/internal/backend"
)

func TestSessionFileIsEncrypted(t *testing.T) {
	s := Store{Dir: filepath.Join(t.TempDir(), "sessions")}
	if err := s.Save(&backend.Session{Context: "ctx", Token: "s.secret-token", DisplayName: "alice"}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(s.Path("ctx"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("secret-token")) || !bytes.HasPrefix(raw, magic) {
		t.Fatalf("session token is readable on disk: %q", raw)
	}
	if out, err := s.Load("ctx"); err != nil || out.Token != "s.secret-token" {
		t.Fatalf("%+v %v", out, err)
	}
}

func TestPlainSessionFromAnEarlierVersionLoads(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	if err := os.WriteFile(s.Path("ctx"), []byte(`{"context":"ctx","token":"old"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := s.Load("ctx"); err != nil || out.Token != "old" {
		t.Fatalf("%+v %v", out, err)
	}
}
