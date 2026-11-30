package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/vexxhost/certssh/internal/config"
)

// fakeTPM stands in for the TPM, which CI machines lack.
type fakeTPM struct {
	created, deleted int
	fail             error
}

func (f *fakeTPM) install(t *testing.T) {
	old := newTPMKey
	newTPMKey = func() (tpmKey, error) {
		if f.fail != nil {
			return nil, f.fail
		}
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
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

// useKeyStorage sets agent.key, which validation only allows on Windows.
func useKeyStorage(e *env, storage string) {
	e.agent.mu.Lock()
	e.agent.cfg.Agent.Key = storage
	e.agent.mu.Unlock()
}

func contextStatus(e *env) ContextStatus {
	return e.agent.Status().Contexts[0]
}

func TestTPMKeyIsUsedAndDeleted(t *testing.T) {
	f := &fakeTPM{}
	f.install(t)
	e := newEnv(t, nil)
	useKeyStorage(e, config.KeyTPM)
	if !certOffered(t, e) {
		t.Fatal("no certificate with a TPM key")
	}
	st := contextStatus(e)
	if f.created != 1 || st.KeyStorage != config.KeyTPM {
		t.Fatalf("created %d TPM keys, storage %q", f.created, st.KeyStorage)
	}
	cs := e.agent.contexts["test"]
	if cs.key.PublicKey().Type() != ssh.KeyAlgoECDSA256 {
		t.Fatalf("certificate key type %s", cs.key.PublicKey().Type())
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
	useKeyStorage(e, config.KeyTPMPreferred)
	if !certOffered(t, e) {
		t.Fatal("tpm-preferred without a TPM must still work")
	}
	if st := contextStatus(e); st.KeyStorage != config.KeyMemory {
		t.Fatalf("storage %q, want memory", st.KeyStorage)
	}
}

func TestTPMRequiredWithoutATPMSignsNothing(t *testing.T) {
	f := &fakeTPM{fail: errors.New("no TPM 2.0")}
	f.install(t)
	e := newEnv(t, nil)
	useKeyStorage(e, config.KeyTPM)
	if certOffered(t, e) || e.agent.Signs() != 0 {
		t.Fatal("agent.key tpm fell back to a key in memory")
	}
}
