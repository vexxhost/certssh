package openbao

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/tink-crypto/tink-go/v2/kwp/subtle"

	"github.com/vexxhost/certssh/internal/backend"
	"github.com/vexxhost/certssh/internal/config"
)

const (
	manageIndex = "/v1/secret/data/certssh/users/alice"
	manageKey   = "/v1/transit/keys/alice-work"
)

func managementServer(t *testing.T, mux *http.ServeMux) (*Backend, *backend.Session) {
	t.Helper()
	mux.HandleFunc("GET /v1/auth/token/lookup-self", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"data":{"entity_id":"alice"}}`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	b, err := New("test", &config.Context{Address: srv.URL, PersonalKeys: &config.PersonalKeys{IndexMount: "secret", TransitMount: "transit"}})
	if err != nil {
		t.Fatal(err)
	}
	return b, &backend.Session{Context: "test", Persona: config.PersonaHuman, Token: "user"}
}

func managementKey(w http.ResponseWriter, pub ed25519.PublicKey) {
	fmt.Fprintf(w, `{"data":{"name":"alice-work","latest_version":1,"type":"ed25519","supports_signing":true,"derived":false,"exportable":false,"allow_plaintext_backup":false,"keys":{"1":{"public_key":%q}}}}`, base64.StdEncoding.EncodeToString(pub))
}

func TestManageImport(t *testing.T) {
	wrapping, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&wrapping.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	public := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	var imported atomic.Bool
	mux.HandleFunc("GET /v1/transit/wrapping_key", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"data":{"public_key":%q}}`, public)
	})
	mux.HandleFunc("PUT "+manageKey+"/import", func(w http.ResponseWriter, r *http.Request) {
		var p map[string]any
		if json.NewDecoder(r.Body).Decode(&p) != nil || len(p) != 5 || p["exportable"] != false || p["allow_plaintext_backup"] != false || p["type"] != "ed25519" || p["hash_function"] != "SHA256" {
			t.Error("unexpected import parameters")
			return
		}
		encoded, _ := p["ciphertext"].(string)
		envelope, err := base64.StdEncoding.DecodeString(encoded)
		n := wrapping.Size()
		if err != nil || len(envelope) <= n {
			t.Error("missing import envelope")
			return
		}
		kek, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, wrapping, envelope[:n], nil)
		if err != nil || len(kek) != 32 {
			t.Error("invalid AES key")
			return
		}
		kwp, err := subtle.NewKWP(kek)
		if err != nil {
			t.Error(err)
			return
		}
		raw, err := kwp.Unwrap(envelope[n:])
		if err != nil {
			t.Error(err)
			return
		}
		got, err := x509.ParsePKCS8PrivateKey(raw)
		if err != nil || !private.Equal(got) {
			t.Error("import did not preserve private key")
		}
		imported.Store(true)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET "+manageKey, func(w http.ResponseWriter, _ *http.Request) {
		if !imported.Load() {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		// Simulate the server returning a different key after import.
		wrong := slices.Clone(pub)
		wrong[0] ^= 1
		managementKey(w, wrong)
	})
	mux.HandleFunc("PUT "+manageIndex, func(http.ResponseWriter, *http.Request) { t.Error("enrolled unverified key") })
	mux.HandleFunc("GET "+manageIndex, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })
	b, s := managementServer(t, mux)
	if _, err := b.ImportPersonal(t.Context(), s, "work", &private); err == nil || !strings.Contains(err.Error(), "fingerprint") {
		t.Fatalf("import: %v", err)
	}
}

func TestManageRecovery(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	var created atomic.Bool
	mux.HandleFunc("GET "+manageKey, func(w http.ResponseWriter, _ *http.Request) {
		if !created.Load() {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		managementKey(w, pub)
	})
	mux.HandleFunc("PUT "+manageKey, func(w http.ResponseWriter, r *http.Request) {
		var params map[string]any
		if json.NewDecoder(r.Body).Decode(&params) != nil || params["type"] != "ed25519" || params["exportable"] != false || params["allow_plaintext_backup"] != false {
			t.Error("unsafe generation parameters")
		}
		if created.Swap(true) {
			t.Error("attempt to overwrite existing Transit key")
		}
		w.WriteHeader(http.StatusNoContent)
	})
	var writes atomic.Int32
	mux.HandleFunc("GET "+manageIndex, func(w http.ResponseWriter, _ *http.Request) {
		switch writes.Load() {
		case 0, 1:
			w.WriteHeader(http.StatusNotFound)
		case 2:
			fmt.Fprint(w, `{"data":{"metadata":{"version":1},"data":{"version":1,"keys":["other"]}}}`)
		default:
			fmt.Fprint(w, `{"data":{"metadata":{"version":2},"data":{"version":1,"keys":["other","work"]}}}`)
		}
	})
	mux.HandleFunc("PUT "+manageIndex, func(w http.ResponseWriter, r *http.Request) {
		var p struct {
			Options map[string]int
			Data    struct {
				Keys    []string
				Version int
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			t.Error(err)
		}
		cas, ok := p.Options["cas"]
		if !ok || p.Data.Version != 1 {
			t.Error("missing CAS or wrong schema version")
		}
		switch writes.Add(1) {
		case 1, 2:
			if cas != 0 || !slices.Equal(p.Data.Keys, []string{"work"}) {
				t.Error("invalid initial enrollment")
			}
			if writes.Load() == 1 {
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, `{"errors":["permission denied"]}`)
			} else {
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprint(w, `{"errors":["check-and-set parameter did not match the current version"]}`)
			}
		case 3:
			if cas != 1 || !slices.Equal(p.Data.Keys, []string{"other", "work"}) {
				t.Error("lost concurrent edit")
			}
			w.WriteHeader(http.StatusNoContent)
		case 4:
			if cas != 2 || !slices.Equal(p.Data.Keys, []string{"other"}) {
				t.Error("incorrect removal")
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Error("unexpected write")
		}
	})
	b, s := managementServer(t, mux)
	ctx := t.Context()
	if _, err := b.GeneratePersonal(ctx, s, "work", "ed25519"); !errors.Is(err, backend.ErrDenied) || !strings.Contains(err.Error(), "certssh keys add work") {
		t.Fatalf("expected recovery instructions: %v", err)
	}
	if _, err := b.GeneratePersonal(ctx, s, "work", "ed25519"); err == nil {
		t.Fatal("replaced an existing key")
	}
	if _, err := b.AddPersonal(ctx, s, "work"); err != nil {
		t.Fatal(err)
	}
	if err := b.RemovePersonal(ctx, s, "work"); err != nil || writes.Load() != 4 {
		t.Fatalf("remove: %v; writes=%d", err, writes.Load())
	}
}
