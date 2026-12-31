package openbao

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/vexxhost/certssh/internal/backend"
	"github.com/vexxhost/certssh/internal/config"
)

func runtimeBackend(t *testing.T, owner string, handle func(*http.Request) any) (*Backend, *backend.Session) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "alice-token" {
			t.Error("wrong token")
		}
		var data any
		if r.Method == "GET" && r.URL.Path == "/v1/auth/token/lookup-self" {
			data = map[string]string{"entity_id": owner}
		} else {
			data = handle(r)
		}
		if data == nil {
			w.WriteHeader(404)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
	}))
	t.Cleanup(srv.Close)
	b, err := New("test", &config.Context{Address: srv.URL, PersonalKeys: &config.PersonalKeys{TransitMount: "ssh", IndexMount: "kv"}})
	if err != nil {
		t.Fatal(err)
	}
	return b, &backend.Session{Context: "test", Token: "alice-token", Persona: "human"}
}

func runtimeIndex(names any) map[string]any {
	return map[string]any{"metadata": map[string]int{"version": 5}, "data": map[string]any{"version": 1, "keys": names}}
}

func runtimeMetadata(name, kind, public string) map[string]any {
	return map[string]any{
		"name": name, "type": kind, "supports_signing": true, "derived": false,
		"exportable": false, "allow_plaintext_backup": false, "latest_version": 2,
		"keys": map[string]any{"1": map[string]string{"public_key": "obsolete"}, "2": map[string]string{"public_key": public}},
	}
}

func TestPersonalKeysOrdered(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	names := []string{"work", "gone", "home", "a", "b", "c", "d", "e", "f"}
	var active, started atomic.Int32
	parallel := make(chan struct{})
	b, s := runtimeBackend(t, "alice", func(r *http.Request) any {
		if r.Method != "GET" {
			t.Errorf("unexpected %s", r.Method)
		}
		if r.URL.Path == "/v1/kv/data/certssh/users/alice" {
			return runtimeIndex(names)
		}
		name, ok := strings.CutPrefix(r.URL.Path, "/v1/ssh/keys/alice-")
		if !ok || !slices.Contains(names, name) {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		n := active.Add(1)
		defer active.Add(-1)
		if n > 4 {
			t.Errorf("too many concurrent reads: %d", n)
		}
		switch started.Add(1) {
		case 1:
			select {
			case <-parallel:
			case <-time.After(5 * time.Second):
				t.Error("no concurrent Transit reads")
			}
		case 2:
			close(parallel)
		}
		if name == "gone" {
			return nil
		}
		return runtimeMetadata("alice-"+name, "ed25519", base64.StdEncoding.EncodeToString(pub))
	})
	keys, warnings, err := b.PersonalKeys(t.Context(), s)
	if err != nil || len(warnings) != 0 {
		t.Fatal(warnings, err)
	}
	var got []string
	for _, k := range keys {
		if k.Owner != "alice" || k.Version != 2 || k.PublicKey.Type() != ssh.KeyAlgoED25519 {
			t.Fatalf("unexpected key %+v", k)
		}
		got = append(got, k.Name)
	}
	if !slices.Equal(got, slices.Delete(names, 1, 2)) {
		t.Fatalf("wrong order: %v", got)
	}
}

func TestPersonalKeysRejectInvalidData(t *testing.T) {
	oversized := make([]string, maxPersonalKeys+1)
	for i := range oversized {
		oversized[i] = fmt.Sprintf("key%d", i)
	}
	for name, index := range map[string]any{
		"oversized": runtimeIndex(oversized),
		"duplicate": runtimeIndex([]string{"work", "work"}), "path": runtimeIndex([]string{"../bob"}),
		"wrong type": runtimeIndex([]int{1}), "null": runtimeIndex(nil),
		"bad schema": map[string]any{"metadata": map[string]int{"version": 1}, "data": map[string]any{"version": 2, "keys": []string{}}},
		"no CAS":     map[string]any{"data": runtimeIndex([]string{})["data"]},
	} {
		t.Run(name, func(t *testing.T) {
			b, s := runtimeBackend(t, "alice", func(r *http.Request) any {
				if r.URL.Path != "/v1/kv/data/certssh/users/alice" {
					t.Errorf("unexpected path %s", r.URL.Path)
				}
				return index
			})
			if _, _, err := b.PersonalKeys(t.Context(), s); err == nil {
				t.Fatal("accepted invalid index")
			}
		})
	}
	for field, value := range map[string]any{
		"name": "bob-work", "type": "", "supports_signing": false,
		"exportable": true, "derived": true, "allow_plaintext_backup": true, "soft_deleted": true,
		"latest_version": 1.5, "keys": map[string]any{"2": map[string]string{"public_key": "short"}},
	} {
		t.Run(field, func(t *testing.T) {
			pub, _, _ := ed25519.GenerateKey(rand.Reader)
			d := runtimeMetadata("alice-work", "ed25519", base64.StdEncoding.EncodeToString(pub))
			d[field] = value
			b, s := runtimeBackend(t, "alice", func(*http.Request) any { return d })
			if _, err := b.readPersonalKey(t.Context(), s, "alice", "work"); err == nil {
				t.Fatal("accepted invalid metadata")
			}
		})
	}
}

func p384PEM(t *testing.T) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(p384PubKey(t).(ssh.CryptoPublicKey).CryptoPublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// A type from a later version hides only itself, not the user's other keys. It
// gets no leniency otherwise.
func TestPersonalKeysSkipUnknownTypes(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	for _, unsafe := range []bool{false, true} {
		b, s := runtimeBackend(t, "alice", func(r *http.Request) any {
			switch r.URL.Path {
			case "/v1/kv/data/certssh/users/alice":
				return runtimeIndex([]string{"work", "v2--future", "p256"})
			case "/v1/ssh/keys/alice-work":
				return runtimeMetadata("alice-work", "ed25519", base64.StdEncoding.EncodeToString(pub))
			case "/v1/ssh/keys/alice-future":
				d := runtimeMetadata("alice-future", "ml-dsa-65", "whatever")
				d["exportable"] = unsafe
				return d
			case "/v1/ssh/keys/alice-p256":
				return runtimeMetadata("alice-p256", "ecdsa-p256", "whatever")
			}
			t.Errorf("unexpected path %s", r.URL.Path)
			return nil
		})
		keys, warnings, err := b.PersonalKeys(t.Context(), s)
		if unsafe {
			if err == nil {
				t.Fatal("accepted an exportable key of an unknown type")
			}
			continue
		}
		if err != nil || len(keys) != 1 || keys[0].Name != "work" {
			t.Fatalf("got %v, %v", keys, err)
		}
		if len(warnings) != 2 || !strings.Contains(warnings[0], `"future" has type "ml-dsa-65"`) || !strings.Contains(warnings[1], `"p256" has type "ecdsa-p256"`) {
			t.Fatalf("warnings %q", warnings)
		}
		if _, err := b.AddPersonal(t.Context(), s, "future"); err == nil || !strings.Contains(err.Error(), "upgrade certssh") {
			t.Fatalf("enrolling an unknown type: %v", err)
		}
	}
}

func TestPersonalKeyIndexEntries(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	transit := map[string]any{}
	add := func(name, kind, public string) { transit[name] = runtimeMetadata("alice-"+name, kind, public) }
	add("work", "ed25519", base64.StdEncoding.EncodeToString(pub))
	add("new", "ecdsa-p384", p384PEM(t))
	add("v2--odd", "ed25519", base64.StdEncoding.EncodeToString(pub)) // 0.9 allowed this name
	add(strings.Repeat("n", 61), "ecdsa-p384", p384PEM(t))
	index := []string{"work", "v2--odd", "gone"}
	b, s := runtimeBackend(t, "alice", func(r *http.Request) any {
		if name, ok := strings.CutPrefix(r.URL.Path, "/v1/ssh/keys/alice-"); ok {
			return transit[name]
		}
		if r.Method != "GET" {
			var p struct{ Data struct{ Keys []string } }
			if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
				t.Error(err)
			}
			index = p.Data.Keys
			return map[string]any{}
		}
		return runtimeIndex(index)
	})
	check := func(wantIndex, wantKeys []string) {
		t.Helper()
		if !slices.Equal(index, wantIndex) {
			t.Fatalf("index %v, want %v", index, wantIndex)
		}
		keys, warnings, err := b.PersonalKeys(t.Context(), s)
		var names []string
		for _, k := range keys {
			names = append(names, k.Name)
		}
		if err != nil || len(warnings) != 0 || !slices.Equal(names, wantKeys) {
			t.Fatalf("keys %v (%v, %v), want %v", names, warnings, err, wantKeys)
		}
	}
	check([]string{"work", "v2--odd", "gone"}, []string{"work", "v2--odd"})
	for range 2 {
		if _, err := b.AddPersonal(t.Context(), s, "new"); err != nil {
			t.Fatal(err)
		}
	}
	check([]string{"work", "v2--odd", "gone", "v2--new"}, []string{"work", "v2--odd", "new"})

	// Listed without the prefix, a P-384 key stops 0.9 from offering any key.
	// Adding it again repairs that, and listed twice it is offered once.
	index = []string{"new", "work", "v2--new"}
	check(index, []string{"new", "work"})
	if _, err := b.AddPersonal(t.Context(), s, "new"); err != nil {
		t.Fatal(err)
	}
	check([]string{"v2--new", "work"}, []string{"new", "work"})
	if _, err := b.GeneratePersonal(t.Context(), s, "new", "ed25519"); err == nil || !strings.Contains(err.Error(), "already enrolled") {
		t.Fatalf("got %v", err)
	}
	if err := b.RemovePersonal(t.Context(), s, "new"); err != nil {
		t.Fatal(err)
	}
	check([]string{"work"}, []string{"work"})

	// "v2--odd" is a key of its own, not another entry for "odd".
	add("odd", "ed25519", base64.StdEncoding.EncodeToString(pub))
	index = []string{"v2--odd"}
	if _, err := b.AddPersonal(t.Context(), s, "odd"); err != nil {
		t.Fatal(err)
	}
	check([]string{"v2--odd", "odd"}, []string{"v2--odd", "odd"})
	if err := b.RemovePersonal(t.Context(), s, "odd"); err != nil {
		t.Fatal(err)
	}
	check([]string{"v2--odd"}, []string{"v2--odd"})

	// A deleted P-384 key hides nothing, and its entry can still be removed.
	index = []string{"work", "v2--deleted"}
	check(index, []string{"work"})
	if err := b.RemovePersonal(t.Context(), s, "deleted"); err != nil {
		t.Fatal(err)
	}
	check([]string{"work"}, []string{"work"})

	if _, err := b.AddPersonal(t.Context(), s, strings.Repeat("n", 61)); !errors.Is(err, errNameTooLong) {
		t.Fatalf("got %v", err)
	}
	if _, err := b.GeneratePersonal(t.Context(), s, strings.Repeat("m", 61), "ecdsa-p384"); !errors.Is(err, errNameTooLong) {
		t.Fatalf("got %v", err)
	}
	if _, err := b.GeneratePersonal(t.Context(), s, "v2--x", "ed25519"); err == nil || !strings.Contains(err.Error(), "cannot start with") {
		t.Fatalf("got %v", err)
	}
	check([]string{"work"}, []string{"work"})
}

func TestSignPersonal(t *testing.T) {
	pub, ed, _ := ed25519.GenerateKey(rand.Reader)
	r, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&r.PublicKey)
	rsaPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	ec, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ = x509.MarshalPKIXPublicKey(&ec.PublicKey)
	ecPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	data := []byte("test authentication request")
	for _, tc := range []struct {
		format, kind, public, hash string
		flags                      agent.SignatureFlags
		private                    any
	}{
		{ssh.KeyAlgoED25519, "ed25519", base64.StdEncoding.EncodeToString(pub), "", 0, ed},
		{ssh.KeyAlgoECDSA384, "ecdsa-p384", ecPEM, "sha2-384", 0, ec},
		{ssh.KeyAlgoRSASHA256, "rsa-2048", rsaPEM, "sha2-256", agent.SignatureFlagRsaSha256, r},
		{ssh.KeyAlgoRSASHA512, "rsa-2048", rsaPEM, "sha2-512", agent.SignatureFlagRsaSha512, r},
	} {
		t.Run(tc.format, func(t *testing.T) {
			signer, err := ssh.NewSignerFromKey(tc.private)
			if err != nil {
				t.Fatal(err)
			}
			sig, err := signer.(ssh.AlgorithmSigner).SignWithAlgorithm(rand.Reader, data, tc.format)
			if err != nil {
				t.Fatal(err)
			}
			if tc.kind == "ecdsa-p384" { // Transit returns ASN.1, not the SSH encoding.
				digest := sha512.Sum384(data)
				if sig.Blob, err = ecdsa.SignASN1(rand.Reader, ec, digest[:]); err != nil {
					t.Fatal(err)
				}
			}
			b, s := runtimeBackend(t, "alice", func(req *http.Request) any {
				if req.URL.Path == "/v1/ssh/keys/alice-work" {
					return runtimeMetadata("alice-work", tc.kind, tc.public)
				}
				if req.Method != "PUT" || req.URL.Path != "/v1/ssh/sign/alice-work" {
					t.Errorf("unexpected %s %s", req.Method, req.URL.Path)
				}
				var body map[string]any
				if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
					t.Error(err)
				}
				if body["key_version"] != float64(2) || body["input"] != base64.StdEncoding.EncodeToString(data) {
					t.Errorf("bad request: %v", body)
				}
				want := map[string]any{"key_version": body["key_version"], "input": body["input"]}
				if tc.hash != "" {
					want["hash_algorithm"] = tc.hash
				}
				if tc.kind == "rsa-2048" {
					want["signature_algorithm"] = "pkcs1v15"
				}
				if !maps.Equal(body, want) {
					t.Errorf("wrong algorithm: %v", body)
				}
				return map[string]any{"key_version": 2, "signature": "vault:v2:" + base64.StdEncoding.EncodeToString(sig.Blob)}
			})
			k, err := b.readPersonalKey(t.Context(), s, "alice", "work")
			if err != nil {
				t.Fatal(err)
			}
			got, err := b.SignPersonal(t.Context(), s, k, data, tc.flags)
			if err != nil || got.Format != tc.format || signer.PublicKey().Verify(data, got) != nil {
				t.Fatalf("got %v, %v", got, err)
			}
			badFlags := []agent.SignatureFlags{0, agent.SignatureFlagRsaSha256 | agent.SignatureFlagRsaSha512}
			if tc.flags == 0 {
				badFlags[0] = agent.SignatureFlagRsaSha256
			}
			for _, flags := range badFlags {
				if _, err := b.SignPersonal(t.Context(), s, k, data, flags); err == nil {
					t.Errorf("accepted flags %d", flags)
				}
			}
		})
	}
}

func TestPersonalOwner(t *testing.T) {
	unexpected := func(r *http.Request) any { t.Errorf("unexpected path %s", r.URL.Path); return nil }
	for _, owner := range []string{"", "../bob", "*"} {
		b, s := runtimeBackend(t, owner, unexpected)
		if _, _, err := b.PersonalKeys(t.Context(), s); err == nil {
			t.Error("accepted invalid entity ID")
		}
	}
	b, s := runtimeBackend(t, "bob", unexpected)
	k := backend.PersonalKey{Owner: "alice", Name: "work", PublicKey: pubKey(t), Version: 2}
	if _, err := b.SignPersonal(t.Context(), s, k, nil, 0); !errors.Is(err, backend.ErrDenied) {
		t.Errorf("foreign key: %v", err)
	}
	s.Persona = "agent"
	if _, _, err := b.PersonalKeys(t.Context(), s); !errors.Is(err, backend.ErrDenied) {
		t.Errorf("agent session: %v", err)
	}
}

func TestClaimOwner(t *testing.T) {
	const owner = "12345678-1234-1234-1234-123456789abc"
	const policy = "certssh-delegated"
	for _, test := range []struct {
		name, persona, claim, grant string
		ttl, maxTTL                 int
		ok                          bool
	}{
		{"human", "human", owner, "default", 3600, 0, true},
		{"delegated", "agent", owner, policy, 1799, 1800, true},
		{"identity grant alone", "agent", owner, "default", 900, 1800, false},
		{"token used as human", "human", owner, policy, 900, 1800, false},
		{"expired", "agent", owner, policy, 0, 1800, false},
		{"no hard limit", "agent", owner, policy, 600, 0, false},
		{"long lease", "agent", owner, policy, 86399, 86400, true},
		{"server allows two days", "agent", owner, policy, 172799, 172800, true},
		{"above hard limit", "agent", owner, policy, 3601, 3600, false},
		{"missing claim", "human", "", "default", 3600, 0, false},
		{"owner prefix", "agent", "12345678", policy, 600, 1800, false},
		{"invalid claim", "agent", "../other", policy, 600, 1800, false},
		{"zero owner", "human", "00000000-0000-0000-0000-000000000000", "default", 3600, 0, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/auth/token/lookup-self" {
					t.Errorf("unexpected call %s", r.URL.Path)
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
					"policies": []string{test.grant}, "identity_policies": []string{policy}, "entity_id": "must-not-be-used",
					"meta": map[string]string{"stable_id": test.claim}, "ttl": test.ttl, "explicit_max_ttl": test.maxTTL,
				}})
			}))
			defer srv.Close()
			mounts := &config.PersonalKeys{TransitMount: "ssh", IndexMount: "kv", Owner: config.KeyOwner{Source: config.OwnerTokenMetadata, Field: "stable_id"}}
			b, err := New("test", &config.Context{Address: srv.URL, DelegatedKeys: mounts, PersonalKeys: mounts})
			if err != nil {
				t.Fatal(err)
			}
			s := &backend.Session{Context: "test", Persona: test.persona, Token: "test", Policies: []string{policy}}
			got, err := b.PersonalOwner(t.Context(), s)
			if test.ok && (err != nil || got != owner) || !test.ok && (!errors.Is(err, backend.ErrDenied) || got != "") {
				t.Fatalf("owner=%q error=%v", got, err)
			}
			if _, err := b.managementOwner(t.Context(), s); test.persona == "agent" && !errors.Is(err, backend.ErrDenied) {
				t.Fatal("agent granted management access")
			}
		})
	}
}

func TestSignPersonalRejectsInvalidResponse(t *testing.T) {
	pub, private, _ := ed25519.GenerateKey(rand.Reader)
	pk, _ := ssh.NewPublicKey(pub)
	k := backend.PersonalKey{Owner: "alice", Name: "work", PublicKey: pk, Version: 2}
	data := []byte("request")
	valid := base64.StdEncoding.EncodeToString(ed25519.Sign(private, data))
	for i, response := range []map[string]any{
		{"key_version": 3, "signature": "vault:v2:" + valid},
		{"key_version": 2, "signature": "vault:v3:" + valid},
		{"key_version": 2, "signature": "vault:v2:" + base64.StdEncoding.EncodeToString(ed25519.Sign(private, []byte("different")))},
		{"key_version": 2, "signature": "vault:v2:%%%"},
	} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			b, s := runtimeBackend(t, "alice", func(*http.Request) any { return response })
			if sig, err := b.SignPersonal(t.Context(), s, k, data, 0); err == nil || sig != nil {
				t.Fatal("returned an invalid signature")
			}
		})
	}
}
