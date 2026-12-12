package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vexxhost/certssh/internal/config"
)

func TestDelegatedLogin(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CERTSSH_CONFIG_DIR", dir)
	t.Setenv("CERTSSH_SYSTEM_CONFIG", "")
	t.Setenv("CERTSSH_CONFIG", config.DefaultPath())
	t.Setenv("HOME", dir)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/agents/oidc/auth_url":
			var data map[string]string
			if err := json.NewDecoder(r.Body).Decode(&data); err != nil || data["role"] != "keys" || data["redirect_uri"] != "http://"+r.Host+"/v1/auth/agents/oidc/callback" {
				t.Error("expected direct login with the delegated role")
			}
			_, _ = io.WriteString(w, `{"data":{"auth_url":"https://example.invalid/approve","state":"pending","poll_interval":"1"}}`)
		case "/v1/auth/agents/oidc/poll":
			_, _ = io.WriteString(w, `{"auth":{"client_token":"test-secret"}}`)
		case "/v1/auth/token/lookup-self":
			_, _ = io.WriteString(w, `{"data":{"ttl":1800,"explicit_max_ttl":1800,"display_name":"alice","policies":["certssh-delegated"],
				"entity_id":"12345678-1234-1234-1234-123456789abc","meta":{"oid":"98765432-1234-1234-1234-123456789abc"}}}`)
		default:
			t.Errorf("unexpected request: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	for _, args := range [][]string{
		{"login", "-as", "agent", "-mount", "agents", "-callback", "direct", "-role", "keys", "-delegated-keys", "team/ssh-keys-v2,index-v2", "-key-owner-field", "oid", "-no-browser", "-no-trust", srv.URL},
		{"login", "-as", "agent", "-no-browser", "-no-trust"},
	} {
		var output bytes.Buffer
		if err := run(args, &output, &output); err != nil {
			t.Fatal(err)
		}
		notice, _, found := strings.Cut(output.String(), "https://example.invalid/approve")
		if !found || !strings.Contains(notice, "sign arbitrary data") || !strings.Contains(notice, "all your keys") ||
			!strings.Contains(notice, "hidden") || !strings.Contains(notice, "added later") || strings.Contains(output.String(), "test-secret") {
			t.Fatalf("unexpected login output: %s", output.String())
		}
	}
	cfg, err := config.Load("")
	if err != nil {
		t.Fatal(err)
	}
	name, c, err := cfg.Resolve("")
	if err != nil {
		t.Fatal(err)
	}
	want := config.PersonalKeys{TransitMount: "team/ssh-keys-v2", IndexMount: "index-v2", Owner: config.KeyOwner{Source: config.OwnerTokenMetadata, Field: "oid"}}
	if c.PersonalKeys != nil || c.DelegatedKeys == nil || *c.DelegatedKeys != want || c.LoginFor(config.PersonaHuman).Role != "" {
		t.Fatalf("wrong saved context: %+v", c)
	}
	if s, err := (&globals{}).store().Load(name); err != nil || s.Persona != config.PersonaAgent {
		t.Fatalf("expected saved agent session: %v", err)
	}
	var owner bytes.Buffer
	if err := run([]string{"keys", "owner"}, &owner, &owner); err != nil || owner.String() != "owner: 98765432-1234-1234-1234-123456789abc\n" {
		t.Fatalf("delegated owner: %v, %q", err, owner.String())
	}
	if err := run([]string{"login", "-as", "agent", "-key-owner-field", "other"}, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "requires -delegated-keys") {
		t.Fatalf("standalone owner override on saved context: %v", err)
	}
}

func TestHumanLoginUsesManagedOwner(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("CERTSSH_CONFIG_DIR", dir)
	t.Setenv("CERTSSH_CONFIG", config.DefaultPath())
	system := filepath.Join(dir, "system.yaml")
	t.Setenv("CERTSSH_SYSTEM_CONFIG", system)
	t.Setenv("BAO_TOKEN", "human-token")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/auth/token/lookup-self" {
			t.Errorf("unexpected request: %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, `{"data":{"ttl":3600,"entity_id":"12345678-1234-1234-1234-123456789abc",
			"meta":{"subject":"98765432-1234-1234-1234-123456789abc"}}}`)
	}))
	defer srv.Close()
	for _, tc := range []struct{ owner, want string }{
		{"", "12345678-1234-1234-1234-123456789abc"},
		{", owner: {source: token_metadata, field: subject}", "98765432-1234-1234-1234-123456789abc"},
	} {
		cfg := `contexts:
  managed:
    address: ` + srv.URL + `
    login: {human: {method: token}}
    personal_keys: {transit_mount: ssh-keys, index_mount: secret` + tc.owner + `}
    delegated_keys: {transit_mount: ssh-keys-v2, index_mount: index-v2, owner: {source: token_metadata, field: oid}}
`
		if err := os.WriteFile(system, []byte(cfg), 0600); err != nil {
			t.Fatal(err)
		}
		var output bytes.Buffer
		if err := run([]string{"login", "-no-trust"}, &output, &output); err != nil || strings.Contains(output.String(), "Delegated access") {
			t.Fatalf("human login: %v, %s", err, output.String())
		}
		output.Reset()
		if err := run([]string{"keys", "owner"}, &output, &output); err != nil || output.String() != "owner: "+tc.want+"\n" {
			t.Fatalf("human owner: %v, %q", err, output.String())
		}
	}
}

func TestDelegatedLoginChecksBeforeAuthentication(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CERTSSH_CONFIG_DIR", dir)
	t.Setenv("CERTSSH_CONFIG", config.DefaultPath())
	system := filepath.Join(dir, "system.yaml")
	t.Setenv("CERTSSH_SYSTEM_CONFIG", system)
	if err := os.WriteFile(system, []byte("contexts:\n  managed: {address: https://example.invalid}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"-delegated-keys", "ssh,index", "-key-owner-field", "oid"}, "requires -as agent"},
		{[]string{"-key-owner-field", "oid"}, "requires -delegated-keys"},
		{[]string{"-as", "agent", "-delegated-keys", ""}, "expected transit_mount,index_mount"},
		{[]string{"-as", "agent", "-delegated-keys", "ssh"}, "expected transit_mount,index_mount"},
		{[]string{"-as", "agent", "-delegated-keys", "ssh,index,owner"}, "expected transit_mount,index_mount"},
		{[]string{"-as", "agent", "-delegated-keys", "ssh,index"}, "requires -key-owner-field"},
		{[]string{"-as", "agent", "-delegated-keys", "ssh,index", "-key-owner-field", ""}, "expected a token metadata field"},
		{[]string{"-as", "agent", "-delegated-keys", "ssh,index", "-key-owner-field", "meta.oid"}, "delegated_keys.owner.field"},
		{[]string{"-as", "agent", "-delegated-keys", "ssh,../index", "-key-owner-field", "oid"}, "delegated_keys.index_mount"},
		{[]string{"-as", "agent", "-key-owner-field", "oid", "-delegated-keys", "ssh,index"}, "is managed"},
	} {
		err := run(append([]string{"login", "-context", "managed"}, tc.args...), io.Discard, io.Discard)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: %v", tc.args, err)
		}
	}
	if _, err := os.Stat(config.DefaultPath()); !os.IsNotExist(err) {
		t.Fatalf("unexpected user config: %v", err)
	}
}
