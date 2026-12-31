package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/vexxhost/certssh/internal/backend"
	"github.com/vexxhost/certssh/internal/config"
)

func TestKeysUsage(t *testing.T) {
	var stderr bytes.Buffer
	err := run([]string{"keys", "-h"}, io.Discard, &stderr)
	if !errors.Is(err, flag.ErrHelp) || !strings.Contains(stderr.String(), "NOT revocation") {
		t.Fatalf("keys -h: %v, %s", err, stderr.String())
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"list", "-context", "other"}, "not defined"},
		{[]string{"owner", "other"}, "wrong number"},
		{[]string{"add", "../other"}, "key names"},
		{[]string{"remove"}, "wrong number"},
		{[]string{"generate", "work", "-type", "rsa-1024"}, "-type: key type \"rsa-1024\" must be one of ecdsa-p384, ed25519"},
		{[]string{"public", "work", "extra"}, "wrong number"},
		{[]string{"import", "work", "-----BEGIN OPENSSH PRIVATE KEY-----\nSENSITIVE"}, "key file path"},
		{[]string{"import", "work", "-", "-passphrase", "SENSITIVE"}, "not defined"},
	} {
		stderr.Reset()
		err := run(append([]string{"keys"}, tc.args...), io.Discard, &stderr)
		if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error()+stderr.String(), "SENSITIVE") {
			t.Fatalf("unexpected keys result: %v, %s", err, stderr.String())
		}
	}
}

func TestKeysRequireCurrentHumanSession(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CERTSSH_CONFIG_DIR", dir)
	t.Setenv("CERTSSH_SYSTEM_CONFIG", "")
	path := filepath.Join(dir, "config.yaml")
	t.Setenv("CERTSSH_CONFIG", path)
	if err := os.WriteFile(path, []byte(`current: example
contexts:
  example:
    address: https://example.invalid
    ca: {host: '-'}
    personal_keys: {transit_mount: ssh-keys, index_mount: secret}
  other:
    address: https://other.invalid
`), 0600); err != nil {
		t.Fatal(err)
	}
	store := (&globals{}).store()
	for _, s := range []*backend.Session{
		{Context: "other", Persona: config.PersonaHuman, Token: "other"},
		{Context: "example", Persona: config.PersonaAgent, Token: "agent"},
		{Context: "example", Persona: config.PersonaHuman, Token: "expired", ExpiresAt: time.Now().Add(-time.Hour)},
		{Context: "example", Persona: config.PersonaHuman},
	} {
		if err := store.Save(s); err != nil {
			t.Fatal(err)
		}
		// Refuse before trying to open the private key.
		err := run([]string{"keys", "import", "work", filepath.Join(dir, "missing")}, io.Discard, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "certssh login") {
			t.Fatalf("keys import with %s session in %s: %v", s.Persona, s.Context, err)
		}
	}
}

func TestKeysRequireOwnPersonaMounts(t *testing.T) {
	t.Setenv("CERTSSH_CONFIG_DIR", t.TempDir())
	t.Setenv("CERTSSH_CONFIG", config.DefaultPath())
	t.Setenv("CERTSSH_SYSTEM_CONFIG", "")
	store := (&globals{}).store()
	for _, tc := range []struct{ persona, configured, want string }{
		{config.PersonaAgent, "personal_keys", "delegated_keys"},
		{config.PersonaHuman, "delegated_keys", "personal_keys"},
		{"unknown", "delegated_keys", "unknown session persona"},
	} {
		cfg := "contexts:\n  example:\n    address: https://example.invalid\n    " + tc.configured + ": {transit_mount: ssh-keys-v2, index_mount: index-v2, owner: {source: token_metadata, field: oid}}\n"
		if err := os.WriteFile(config.DefaultPath(), []byte(cfg), 0600); err != nil {
			t.Fatal(err)
		}
		if err := store.Save(&backend.Session{Context: "example", Persona: tc.persona, Token: "sensitive"}); err != nil {
			t.Fatal(err)
		}
		err := run([]string{"keys", "list"}, io.Discard, io.Discard)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s listing with %s: %v", tc.persona, tc.configured, err)
		}
	}
}

func TestDelegatedKeysDenyManagement(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CERTSSH_CONFIG_DIR", dir)
	t.Setenv("CERTSSH_CONFIG", config.DefaultPath())
	t.Setenv("CERTSSH_SYSTEM_CONFIG", "")
	if err := os.WriteFile(config.DefaultPath(), []byte(`contexts:
  example:
    address: https://example.invalid
    personal_keys: {transit_mount: ssh-keys, index_mount: secret}
    delegated_keys: {transit_mount: ssh-keys-v2, index_mount: index-v2, owner: {source: token_metadata, field: oid}}
`), 0600); err != nil {
		t.Fatal(err)
	}
	store := (&globals{}).store()
	s := &backend.Session{Context: "example", Persona: config.PersonaAgent, Token: "sensitive"}
	if err := store.Save(s); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"add", "work"}, {"remove", "work"}, {"generate", "work"}, {"import", "work", filepath.Join(dir, "missing")},
	} {
		var out bytes.Buffer
		err := run(append([]string{"keys"}, args...), &out, &out)
		if err == nil || !strings.Contains(err.Error(), "human session") || out.Len() != 0 {
			t.Fatalf("agent keys %v: %v, %s", args, err, out.String())
		}
	}
	s.ExpiresAt = time.Now().Add(-time.Hour)
	if err := store.Save(s); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"list"}, {"public", "work"}, {"owner"}} {
		err := run(append([]string{"keys"}, args...), io.Discard, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "certssh login -as agent") {
			t.Fatalf("expired agent keys %v: %v", args, err)
		}
	}
}

type keyStore interface{ backend.PersonalKeys }

type testKeys struct {
	keyStore
	key     backend.PersonalKey
	removed string
}

func (b *testKeys) PersonalKeys(context.Context, *backend.Session) ([]backend.PersonalKey, []string, error) {
	return []backend.PersonalKey{b.key}, nil, nil
}

func (b *testKeys) RemovePersonal(_ context.Context, _ *backend.Session, name string) error {
	b.removed = name
	return nil
}

func (b *testKeys) ImportPersonal(_ context.Context, _ *backend.Session, name string, private any) (backend.PersonalKey, error) {
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		return backend.PersonalKey{}, err
	}
	b.key = backend.PersonalKey{Name: name, PublicKey: signer.PublicKey()}
	return b.key, nil
}

func TestKeysOutput(t *testing.T) {
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(private, "sensitive-comment")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	g := &globals{out: &out, errOut: io.Discard}
	b := new(testKeys)
	s := &backend.Session{Persona: config.PersonaHuman}
	call := func(action string, args ...string) string {
		t.Helper()
		out.Reset()
		if err := runKeys(g, b, s, action, "", args); err != nil {
			t.Fatalf("%s: %v", action, err)
		}
		return out.String()
	}
	line := "work\tssh-ed25519\t" + ssh.FingerprintSHA256(public) + "\n"
	if got := call("import", "work", path); got != line {
		t.Fatalf("unexpected import output: %s", got)
	}
	if got := call("list"); got != line {
		t.Fatalf("unexpected listing: %s", got)
	}
	if got := call("public", "work"); got != string(ssh.MarshalAuthorizedKey(public)) {
		t.Fatalf("unexpected public key: %s", got)
	}
	if got := call("remove", "work"); b.removed != "work" || !strings.Contains(got, "NOT revocation") {
		t.Fatalf("removed %q: %s", b.removed, got)
	}
	t.Run("stdin", func(t *testing.T) {
		stdin, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer stdin.Close()
		previous := os.Stdin
		os.Stdin = stdin
		defer func() { os.Stdin = previous }()
		out.Reset()
		if err := runKeys(g, b, s, "import", "", []string{"work", "-"}); err != nil || out.String() != line {
			t.Fatalf("stdin import: %v, %s", err, out.String())
		}
	})
}

func TestEncryptedPrivateKey(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(private, "", []byte("test passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	data := pem.EncodeToMemory(block)
	got, err := parsePrivateKey(bytes.NewReader(data), func() ([]byte, error) { return []byte("test passphrase"), nil })
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(got)
	if err != nil {
		t.Fatal(err)
	}
	if !private.Public().(ed25519.PublicKey).Equal(signer.PublicKey().(ssh.CryptoPublicKey).CryptoPublicKey()) {
		t.Fatal("wrong key after decryption")
	}
	if _, err := parsePrivateKey(bytes.NewReader(data), func() ([]byte, error) { return nil, io.EOF }); !errors.Is(err, io.EOF) {
		t.Fatalf("prompt failure: %v", err)
	}
}
