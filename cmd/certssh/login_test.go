package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vexxhost/certssh/internal/config"
)

func TestDelegatedLogin(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CERTSSH_CONFIG_DIR", dir)
	t.Setenv("CERTSSH_SYSTEM_CONFIG", "")
	t.Setenv("CERTSSH_CONFIG", config.DefaultPath())
	t.Setenv("HOME", dir)
	var ttl, renewals atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/agents/oidc/auth_url":
			var data map[string]string
			if err := json.NewDecoder(r.Body).Decode(&data); err != nil || data["role"] != "keys" || data["redirect_uri"] != "http://"+r.Host+"/v1/auth/agents/oidc/callback" {
				t.Error("expected direct login with the delegated role")
			}
			_, _ = io.WriteString(w, `{"data":{"auth_url":"https://example.invalid/approve","state":"pending","poll_interval":"1"}}`)
		case "/v1/auth/agents/oidc/poll":
			ttl.Store(1800)
			_, _ = io.WriteString(w, `{"auth":{"client_token":"test-secret","renewable":true,"lease_duration":1800}}`)
		case "/v1/auth/token/renew-self":
			var body struct{ Increment int }
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Increment != 86400 || r.Header.Get("X-Vault-Token") != "test-secret" {
				t.Error("expected a 24h renewal of the new OIDC token")
			}
			renewals.Add(1)
			ttl.Store(86390) // Ten seconds of the hard lifetime already elapsed.
			_, _ = io.WriteString(w, `{"auth":{"client_token":"test-secret","renewable":true,"lease_duration":86390}}`)
		case "/v1/auth/token/lookup-self":
			_, _ = fmt.Fprintf(w, `{"data":{"ttl":%d,"renewable":true,"explicit_max_ttl":86400,"display_name":"alice","policies":["certssh-delegated"],
				"entity_id":"12345678-1234-1234-1234-123456789abc","meta":{"oid":"98765432-1234-1234-1234-123456789abc"}}}`, ttl.Load())
		case "/v1/auth/token/revoke-self":
			http.Error(w, `{"errors":["denied test-secret"]}`, http.StatusForbidden)
		default:
			t.Errorf("unexpected request: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	for i, args := range [][]string{
		{"login", "-context", "team", "-as", "agent", "-mount", "agents", "-callback", "direct", "-role", "keys", "-delegated-keys", "team/ssh-keys-v2,index-v2", "-key-owner-field", "oid", "-no-browser", "-no-trust", srv.URL, "-ttl", "24h"},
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
		if renewals.Load() != 1 || !strings.Contains(notice, "renewable token") || strings.Contains(notice, "Requested session TTL: 24h") != (i == 0) {
			t.Fatalf("login %d: %d renewals, notice %q", i, renewals.Load(), notice)
		}
		s, err := (&globals{}).store().Load("team")
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(output.String(), "shorter lease than requested") != (i == 0) {
			t.Fatalf("unexpected lease warning: %s", output.String())
		}
		want := []time.Duration{24*time.Hour - 10*time.Second, 30 * time.Minute}[i]
		if left := time.Until(s.ExpiresAt); s.Renewable || left > want || left < want-5*time.Second {
			t.Fatalf("login %d: remaining TTL %s, want about %s", i, left, want)
		}
		var status bytes.Buffer
		if err := run([]string{"status"}, &status, &status); err != nil {
			t.Fatal(err)
		}
		expiry := s.ExpiresAt.Local().Format("Jan 2 15:04:05 MST")
		if !strings.Contains(status.String(), expiry) || !strings.Contains(output.String(), expiry) {
			t.Fatalf("missing actual expiry %s in login or status output", expiry)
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
	var warning bytes.Buffer
	if err := run([]string{"logout"}, io.Discard, &warning); err != nil || !strings.Contains(warning.String(), "could not confirm revocation") || strings.Contains(warning.String(), "test-secret") {
		t.Fatalf("logout after denied revocation: %v, %q", err, warning.String())
	}
}

func TestLoginTTLValidation(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CERTSSH_CONFIG_DIR", dir)
	t.Setenv("CERTSSH_CONFIG", config.DefaultPath())
	t.Setenv("CERTSSH_SYSTEM_CONFIG", "")
	for _, value := range []string{"", "0", "0s", "-1h", "1", "500ms", "10s", "12.5s", "2147483648s", "999999999999h"} {
		err := run([]string{"login", "-as", "agent", "-ttl=" + value}, io.Discard, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "-ttl") {
			t.Errorf("-ttl=%q: %v", value, err)
		}
	}
	if err := os.WriteFile(config.DefaultPath(), []byte(`contexts:
  saved:
    address: https://example.invalid
    login: {agent: {method: token}}
`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, flags := range [][]string{
		{}, {"-as", "human"}, {"-as", "agent"}, // saved token method
		{"-as", "agent", "-method", "oidc", "-token", "provided"},
		{"-as", "agent", "-method", "oidc", "-backend", "vault"},
		{"-as", "agent", "-method", "oidc", "-backend", "local"},
	} {
		err := run(append([]string{"login", "-ttl", "3h30m", "-no-browser"}, flags...), io.Discard, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "-ttl requires") {
			t.Errorf("%v: %v", flags, err)
		}
	}
}

func TestLoginSaveFailureRevokesOnlyNewOIDCTokens(t *testing.T) {
	for _, tc := range []struct {
		method     string
		failConfig bool
	}{
		{"oidc", true}, {"oidc", false}, {"token", false},
	} {
		t.Run(fmt.Sprintf("%s/failConfig=%t", tc.method, tc.failConfig), func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("CERTSSH_CONFIG_DIR", dir)
			t.Setenv("CERTSSH_CONFIG", config.DefaultPath())
			t.Setenv("CERTSSH_SYSTEM_CONFIG", "")
			t.Setenv("BAO_TOKEN", "provided")
			if !tc.failConfig {
				if err := os.WriteFile(filepath.Join(dir, "sessions"), nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			var revoked atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/auth/oidc/oidc/auth_url":
					_, _ = io.WriteString(w, `{"data":{"auth_url":"https://example.invalid/approve","state":"pending","poll_interval":"1"}}`)
				case "/v1/auth/oidc/oidc/poll":
					_, _ = io.WriteString(w, `{"auth":{"client_token":"new-token"}}`)
				case "/v1/auth/token/lookup-self":
					if tc.failConfig {
						// Block the atomic config rename after config.Load has succeeded.
						if err := os.MkdirAll(config.DefaultPath(), 0700); err != nil {
							t.Error(err)
						}
					}
					_, _ = io.WriteString(w, `{"data":{"ttl":1800,"explicit_max_ttl":86400}}`)
				case "/v1/auth/token/revoke-self":
					if r.Header.Get("X-Vault-Token") != "new-token" {
						t.Error("wrong token revoked")
					}
					revoked.Add(1)
					if tc.failConfig {
						http.Error(w, "could not revoke new-token", http.StatusBadRequest)
						return
					}
					w.WriteHeader(http.StatusNoContent)
				default:
					t.Errorf("unexpected request: %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			err := run([]string{"login", "-as", "agent", "-method", tc.method, "-no-browser", "-no-trust", srv.URL}, io.Discard, io.Discard)
			var renameErr *os.LinkError
			var pathErr *os.PathError
			if (tc.failConfig && !errors.As(err, &renameErr)) || (!tc.failConfig && !errors.As(err, &pathErr)) {
				t.Fatalf("expected a persistence error, got %v", err)
			}
			if strings.Contains(err.Error(), "failed to revoke") != tc.failConfig || strings.Contains(err.Error(), "new-token") {
				t.Fatalf("unexpected cleanup error: %v", err)
			}
			if got := revoked.Load(); (tc.method == "oidc" && got != 1) || (tc.method == "token" && got != 0) {
				t.Fatalf("unexpected revocations: %d", got)
			}
		})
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
