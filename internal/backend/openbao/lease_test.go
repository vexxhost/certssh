package openbao

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vexxhost/certssh/internal/backend"
	"github.com/vexxhost/certssh/internal/config"
)

func TestLoginTTLRequiresAgentOIDC(t *testing.T) {
	for _, tc := range []struct {
		persona, method string
		ttl             time.Duration
	}{
		{"human", "oidc", time.Hour},
		{"agent", "token", time.Hour},
		{"agent", "wam", time.Hour},
		{"agent", "oidc", -time.Minute},
		{"agent", "oidc", 10 * time.Second},
		{"agent", "oidc", time.Minute + time.Millisecond},
		{"agent", "oidc", (1 << 31) * time.Second},
	} {
		b := &Backend{ctx: &config.Context{Login: map[string]config.Login{tc.persona: {Method: tc.method}}}}
		if _, err := b.Login(t.Context(), tc.persona, backend.LoginOptions{TTL: tc.ttl}); err == nil || !strings.Contains(err.Error(), "-ttl") {
			t.Errorf("%s %s %s: expected validation before login, got %v", tc.persona, tc.method, tc.ttl, err)
		}
	}
}

func TestAgentOIDCLease(t *testing.T) {
	const owner = "12345678-1234-1234-1234-123456789abc"
	for _, tc := range []struct {
		name         string
		request      time.Duration
		certOnly     bool
		initialOwner string
		renewal      int // seconds, zero means no renewal, negative means denied
		finalTTL     int
		wantErr      string
	}{
		{"default", 0, false, owner, 0, 1800, ""},
		{"full day", 24 * time.Hour, false, owner, 86400, 86399, ""},
		{"shorter grant", 3 * time.Hour, false, owner, 7200, 7199, ""},
		{"certificate only", 15 * time.Minute, true, "", 900, 899, ""},
		{"above maximum", 25 * time.Hour, false, owner, 0, 0, "explicit_max_ttl"},
		{"default without owner", 0, false, "", 0, 0, "UUID"},
		{"invalid before renewal", time.Hour, false, "invalid", 0, 0, "UUID"},
		{"denied", time.Hour, false, owner, -1, 0, "renew-self: OpenBao returned HTTP 403"},
		{"excessive renewal", time.Hour, false, owner, 7200, 0, "excessive"},
		{"excessive final lease", time.Hour, false, owner, 3600, 7200, "longer"},
		{"invalid final delegation", time.Hour, false, owner, 3600, 0, "explicit_max_ttl"},
		{"missing expiration", time.Hour, true, "", 3600, 0, "expiration"},
		{"late expiration", time.Hour, true, "", 3600, 3600, "longer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			now := time.Now()
			var renewals, revocations atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, "/v1/auth/token/") && r.Header.Get("X-Vault-Token") != "new-token" {
					t.Error("token operation did not use the newly issued credential")
				}
				switch r.URL.Path {
				case "/v1/auth/oidc/oidc/auth_url":
					_, _ = io.WriteString(w, `{"data":{"auth_url":"https://example.invalid","state":"pending","poll_interval":"1"}}`)
				case "/v1/auth/oidc/oidc/poll":
					_, _ = io.WriteString(w, `{"auth":{"client_token":"new-token"}}`)
				case "/v1/auth/token/lookup-self":
					ttl := 1800
					if renewals.Load() > 0 {
						ttl = tc.finalTTL
					}
					data := map[string]any{"ttl": ttl, "renewable": true}
					if tc.certOnly {
						data["expire_time"] = now.Add(time.Duration(ttl) * time.Second)
						if renewals.Load() > 0 && (tc.name == "late expiration" || tc.name == "missing expiration") {
							data["expire_time"] = now.Add(12 * time.Hour)
						}
					} else {
						data["policies"] = []string{"certssh-delegated"}
						data["explicit_max_ttl"] = 86400
						data["meta"] = map[string]string{"oid": tc.initialOwner}
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
				case "/v1/auth/token/renew-self":
					var body map[string]int
					if renewals.Add(1) != 1 || tc.renewal == 0 || json.NewDecoder(r.Body).Decode(&body) != nil || body["increment"] != int(tc.request/time.Second) {
						t.Errorf("unexpected renewal: %v", body)
					}
					if tc.renewal < 0 {
						http.Error(w, `{"errors":["new-token denied"]}`, http.StatusForbidden)
						return
					}
					_, _ = fmt.Fprintf(w, `{"auth":{"lease_duration":%d,"renewable":true}}`, tc.renewal)
				case "/v1/auth/token/revoke-self":
					revocations.Add(1)
					if tc.renewal < 0 {
						http.Error(w, `{"errors":["new-token denied"]}`, http.StatusForbidden)
						return
					}
					w.WriteHeader(http.StatusNoContent)
				default:
					t.Errorf("unexpected path: %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			cfg := &config.Context{Address: srv.URL}
			if !tc.certOnly {
				cfg.DelegatedKeys = &config.PersonalKeys{Owner: config.KeyOwner{Source: config.OwnerTokenMetadata, Field: "oid"}}
			}
			b, err := New("test", cfg)
			if err != nil {
				t.Fatal(err)
			}
			b.now = func() time.Time { return now }
			s, err := b.Login(t.Context(), "agent", backend.LoginOptions{TTL: tc.request})
			if tc.wantErr != "" {
				if s != nil || err == nil || !strings.Contains(err.Error(), tc.wantErr) || strings.Contains(err.Error(), "new-token") || revocations.Load() != 1 {
					t.Fatalf("expected %q and revocation, got err=%v revocations=%d", tc.wantErr, err, revocations.Load())
				}
				if tc.renewal < 0 && !strings.Contains(err.Error(), "could not confirm revocation") {
					t.Fatal("did not report failed revocation")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if s.ExpiresAt.Sub(now) != time.Duration(tc.finalTTL)*time.Second || s.Renewable || s.RenewedAt.IsZero() != (tc.request == 0) || revocations.Load() != 0 {
				t.Errorf("unexpected lease: remaining=%s renewable=%t renewed=%v revocations=%d", s.ExpiresAt.Sub(now), s.Renewable, s.RenewedAt, revocations.Load())
			}
		})
	}
}
