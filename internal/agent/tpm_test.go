package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/vexxhost/certssh/internal/config"
	"github.com/vexxhost/certssh/internal/keytype"
	"github.com/vexxhost/certssh/internal/tpmkey"
)

// fakeTPM stands in for the TPM, which CI machines lack.
type fakeTPM struct {
	created, deleted int
	fail             error
	failP384         error
}

func (f *fakeTPM) install(t *testing.T) {
	old := newTPMKey
	newTPMKey = func(curve elliptic.Curve) (tpmKey, error) {
		if f.fail != nil {
			return nil, f.fail
		}
		if curve == elliptic.P384() && f.failP384 != nil {
			return nil, f.failP384
		}
		k, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			return nil, err
		}
		f.created++
		return fakeKey{k, f}, nil
	}
	t.Cleanup(func() { newTPMKey = old })
}

type fakeKey struct {
	*ecdsa.PrivateKey
	f *fakeTPM
}

func (k fakeKey) Delete() error { k.f.deleted++; return nil }

// useKey sets agent.key, which validation only allows on Windows, and
// agent.key_type, like a reload does.
func useKey(e *env, storage string, typ keytype.Type) {
	cs := e.agent.contexts["test"]
	cs.mu.Lock()
	cs.configureKeyLocked(keySettings{storage: storage, typ: typ})
	cs.mu.Unlock()
}

func contextStatus(e *env) ContextStatus {
	return e.agent.Status().Contexts[0]
}

func TestTPMKeyIsUsedAndDeleted(t *testing.T) {
	f := &fakeTPM{}
	f.install(t)
	e := newEnv(t, nil)
	useKey(e, config.KeyTPM, keytype.ECDSAP384)
	if !certOffered(t, e) {
		t.Fatal("no certificate with a TPM key")
	}
	st := contextStatus(e)
	if f.created != 1 || st.KeyStorage != config.KeyTPM {
		t.Fatalf("created %d TPM keys, storage %q", f.created, st.KeyStorage)
	}
	cs := e.agent.contexts["test"]
	if cs.key.PublicKey().Type() != ssh.KeyAlgoECDSA384 || st.KeyWarning != "" {
		t.Fatalf("certificate key type %s, warning %q", cs.key.PublicKey().Type(), st.KeyWarning)
	}

	// A new login gets a new key; the old one leaves the TPM.
	e.login(config.PersonaHuman)
	if !certOffered(t, e) || f.created != 2 || f.deleted != 1 {
		t.Fatalf("after a new login: created %d, deleted %d", f.created, f.deleted)
	}
	e.agent.Close()
	if f.deleted != 2 {
		t.Fatalf("stopping the agent left %d TPM keys", f.created-f.deleted)
	}
}

func TestTPMPreferredFallsBackToMemory(t *testing.T) {
	f := &fakeTPM{fail: errors.New("no TPM 2.0")}
	f.install(t)
	e := newEnv(t, nil)
	useKey(e, config.KeyTPMPreferred, keytype.ECDSAP384)
	if !certOffered(t, e) {
		t.Fatal("tpm-preferred without a TPM must still work")
	}
	if st := contextStatus(e); st.KeyStorage != config.KeyMemory || st.KeyType != "ecdsa-p384" {
		t.Fatalf("%s key in %q, want ecdsa-p384 in memory", st.KeyType, st.KeyStorage)
	}
}

func TestTPMRequiredWithoutATPMSignsNothing(t *testing.T) {
	f := &fakeTPM{fail: errors.New("no TPM 2.0")}
	f.install(t)
	e := newEnv(t, nil)
	useKey(e, config.KeyTPM, keytype.ECDSAP384)
	if certOffered(t, e) || e.agent.Signs() != 0 {
		t.Fatal("agent.key tpm fell back to a key in memory")
	}
	if st := contextStatus(e); !strings.Contains(st.KeyWarning, "no TPM 2.0") {
		t.Fatalf("status does not say why there is no key: %q", st.KeyWarning)
	}
}

func TestTPMWithoutP384UsesP256AndWarns(t *testing.T) {
	for _, storage := range []string{config.KeyTPM, config.KeyTPMPreferred} {
		f := &fakeTPM{failP384: fmt.Errorf("creating the TPM key: %w", tpmkey.ErrUnsupported)}
		f.install(t)
		e := newEnv(t, nil)
		logs := captureLog(e)
		useKey(e, storage, keytype.ECDSAP384)
		if !certOffered(t, e) {
			t.Fatalf("%s: no certificate", storage)
		}
		st := contextStatus(e)
		if st.KeyStorage != config.KeyTPM || st.KeyType != "ecdsa-p256" || !strings.Contains(st.KeyWarning, "does not support ecdsa-p384") {
			t.Fatalf("%s: status %+v", storage, st)
		}
		if !strings.Contains(logs.String(), "level=WARN msg=\"this TPM does not support ecdsa-p384") {
			t.Fatalf("%s: no warning in the log:\n%s", storage, logs)
		}
	}
}

// Only a TPM that says it lacks P-384 gets the weaker key.
func TestTPMFailureDoesNotWeakenTheKey(t *testing.T) {
	f := &fakeTPM{failP384: errors.New("TPM is locked out")}
	f.install(t)
	e := newEnv(t, nil)
	useKey(e, config.KeyTPM, keytype.ECDSAP384)
	if certOffered(t, e) || f.created != 0 {
		t.Fatal("a failing TPM got a P-256 key")
	}
	useKey(e, config.KeyTPMPreferred, keytype.ECDSAP384)
	if !certOffered(t, e) || f.created != 0 {
		t.Fatal("tpm-preferred must use a key in memory")
	}
	if st := contextStatus(e); st.KeyType != "ecdsa-p384" || st.KeyStorage != config.KeyMemory {
		t.Fatalf("status %+v", st)
	}
}

func TestEd25519NeverComesFromTheTPM(t *testing.T) {
	f := &fakeTPM{}
	f.install(t)
	e := newEnv(t, nil)
	useKey(e, config.KeyTPM, keytype.Ed25519)
	if certOffered(t, e) {
		t.Fatal("agent.key tpm used another key type or a key in memory")
	}
	if st := contextStatus(e); !strings.Contains(st.KeyWarning, "cannot hold ed25519") {
		t.Fatalf("status does not explain: %q", st.KeyWarning)
	}
	useKey(e, config.KeyTPMPreferred, keytype.Ed25519)
	if !certOffered(t, e) || f.created != 0 {
		t.Fatal("tpm-preferred must put an Ed25519 key in memory")
	}
	if st := contextStatus(e); st.KeyType != "ed25519" || st.KeyStorage != config.KeyMemory {
		t.Fatalf("status %+v", st)
	}
}
