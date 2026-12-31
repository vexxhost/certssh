package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
	"gopkg.in/yaml.v3"

	"github.com/vexxhost/certssh/internal/backend"
	"github.com/vexxhost/certssh/internal/config"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// captureLog must be called before the agent is used.
func captureLog(e *env) *syncBuffer {
	b := &syncBuffer{}
	e.agent.log = slog.New(slog.NewTextHandler(b, nil))
	return b
}

// roleCA is a CA whose signing role allows only some key types. It records
// the type of every key it is asked to sign.
type roleCA struct {
	backend.Backend
	allowed []string
	entered chan struct{} // when set, Sign reports here
	release chan struct{} // and waits for this
	mu      sync.Mutex
	asked   []string
}

func (r *roleCA) Sign(ctx context.Context, s *backend.Session, req backend.SignRequest) (*ssh.Certificate, error) {
	r.mu.Lock()
	first := len(r.asked) == 0
	r.asked = append(r.asked, req.PublicKey.Type())
	r.mu.Unlock()
	if first && r.entered != nil {
		close(r.entered)
		<-r.release
	}
	if !slices.Contains(r.allowed, req.PublicKey.Type()) {
		return nil, fmt.Errorf("%w: %w", backend.ErrKeyRefused, backend.ErrDenied)
	}
	return r.Backend.Sign(ctx, s, req)
}

func (r *roleCA) requests() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.asked)
}

func useRole(e *env, r *roleCA) {
	cs := e.agent.contexts["test"]
	r.Backend, cs.backend = cs.backend, r
}

// setKeyTypes edits the configuration file and reloads the agent.
func (e *env) setKeyTypes(global, context string) {
	e.t.Helper()
	cfg, err := config.Load(e.cfgPath)
	if err != nil {
		e.t.Fatal(err)
	}
	cfg.Agent.KeyType, cfg.Contexts["test"].KeyType = global, context
	data, err := yaml.Marshal(cfg)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(e.cfgPath, data, 0o600); err != nil {
		e.t.Fatal(err)
	}
	if err := e.agent.Reload(); err != nil {
		e.t.Fatal(err)
	}
}

// The CA in these tests is Ed25519, so this also covers one signing a P-384 key.
func TestKeyTypePerContext(t *testing.T) {
	requireSSH(t)
	e := newEnv(t, nil)
	infra, _ := e.server([]string{"infra-1"}, "env:infra", nil, true)
	for _, tc := range []struct{ global, context, want string }{
		{"", "", ssh.CertAlgoECDSA384v01},
		{"ed25519", "", ssh.CertAlgoED25519v01},
		{"ed25519", "ecdsa-p384", ssh.CertAlgoECDSA384v01},
		{"", "ed25519", ssh.CertAlgoED25519v01},
	} {
		e.setKeyTypes(tc.global, tc.context)
		if err := e.ssh(infra, "infra-1"); err != nil {
			t.Fatalf("%+v: %v", tc, err)
		}
		certs := e.agent.contexts["test"].cached(e.agent.now())
		if len(certs) != 1 || certs[0].cert.Type() != tc.want || certs[0].cert.SignatureKey.Type() != ssh.KeyAlgoED25519 {
			t.Fatalf("%+v: certificates %v", tc, certs)
		}
	}
}

func TestRefusedKeyTypeIsNotRetriedWithAnother(t *testing.T) {
	e := newEnv(t, nil)
	logs := captureLog(e)
	ca := &roleCA{allowed: []string{ssh.KeyAlgoED25519}}
	useRole(e, ca)
	cs := e.agent.contexts["test"]
	for range 2 {
		// The refusal holds for the second principal too.
		_, err := e.agent.ensureFirst(cs, []string{"env:infra", "env:public"}, "infra-1")
		if err == nil {
			t.Fatal("got a certificate")
		}
		for _, want := range []string{"ecdsa-p384", "agent.key_type", `"ec": 384`, "allowed_user_key_lengths"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error does not mention %s: %v", want, err)
			}
		}
	}
	if got := ca.requests(); !slices.Equal(got, []string{ssh.KeyAlgoECDSA384}) {
		t.Fatalf("the CA was asked to sign %v, want one P-384 key", got)
	}
	if st := contextStatus(e); len(st.Denied) != 1 || !strings.Contains(st.Denied[0].Reason, "agent.key_type") {
		t.Fatalf("status %+v", st.Denied)
	}
	if !strings.Contains(logs.String(), "level=WARN msg=\"CA refused to sign\"") {
		t.Fatalf("no warning in the log:\n%s", logs)
	}

	// Following the advice works at once: the refusal was for the old key.
	e.setKeyTypes("ed25519", "")
	if _, err := e.agent.ensure(cs, []string{"env:infra"}, "infra-1"); err != nil {
		t.Fatal(err)
	}
}

func TestKeyTypeChangeWhileSigning(t *testing.T) {
	for _, allowed := range [][]string{{ssh.KeyAlgoECDSA384, ssh.KeyAlgoED25519}, {ssh.KeyAlgoED25519}} {
		e := newEnv(t, nil)
		ca := &roleCA{allowed: allowed, entered: make(chan struct{}), release: make(chan struct{})}
		useRole(e, ca)
		cs := e.agent.contexts["test"]
		old := make(chan error, 1)
		go func() {
			_, err := e.agent.ensure(cs, []string{"env:infra"}, "infra-1")
			old <- err
		}()
		<-ca.entered
		e.setKeyTypes("ed25519", "")
		// A new request does not wait for, or get the answer to, the old one.
		c, err := e.agent.ensure(cs, []string{"env:infra"}, "infra-1")
		if err != nil || c.cert.Key.Type() != ssh.KeyAlgoED25519 {
			t.Fatalf("after the change: %v %v", c, err)
		}
		close(ca.release)
		if err := <-old; err == nil {
			t.Fatal("returned a certificate for a key the agent no longer has")
		}
		if st := contextStatus(e); len(st.Certificates) != 1 || len(st.Denied) != 0 {
			t.Fatalf("the old answer was kept: %+v", st)
		}
	}
}

// A connection that waited for a login can come back to a context a reload has
// replaced since. It must not create a key there with the old settings.
func TestReplacedContextGetsNoKey(t *testing.T) {
	e := newEnv(t, nil)
	old := e.agent.contexts["test"]
	ca := &roleCA{allowed: []string{ssh.KeyAlgoECDSA384}}
	useRole(e, ca)
	e.setKeyTypes("", "ed25519")
	if e.agent.contexts["test"] == old {
		t.Fatal("the context was not replaced")
	}
	if _, err := e.agent.ensure(old, []string{"env:infra"}, "infra-1"); !errors.Is(err, errKeyReplaced) {
		t.Fatalf("got %v", err)
	}
	if old.key != nil || len(ca.requests()) != 0 {
		t.Fatal("the replaced context created a key")
	}
}

func TestFailedReloadChangesNothing(t *testing.T) {
	e := newEnv(t, nil)
	cs := e.agent.contexts["test"]
	before, err := e.agent.ensure(cs, []string{"env:infra"}, "infra-1")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(e.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Agent.KeyType = "ed25519"
	cfg.Contexts["zz"] = &config.Context{Address: "https://bao.example.com",
		Profiles: config.Profiles{Source: "file", Path: filepath.Join(e.dir, "missing.yaml")}}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.cfgPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	for range 20 { // contexts load in random order
		if err := e.agent.Reload(); err == nil {
			t.Fatal("reloaded with a missing profile file")
		}
	}
	after, err := e.agent.ensure(cs, []string{"env:infra"}, "infra-1")
	if err != nil || after != before || cs.settings.typ.Name != "ecdsa-p384" {
		t.Fatalf("a failed reload replaced the key: %v, %v", cs.settings, err)
	}
}
