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
	"time"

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
	fail    error         // when set, the answer to every request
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
	if r.fail != nil {
		return nil, r.fail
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

// expect checks the types the CA was asked to sign since the last call.
func (r *roleCA) expect(t *testing.T, want ...string) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if !slices.Equal(r.asked, want) {
		t.Fatalf("the CA was asked to sign %v, want %v", r.asked, want)
	}
	r.asked = nil
}

func useRole(e *env, r *roleCA) {
	cs := e.agent.contexts["test"]
	r.Backend, cs.backend = cs.backend, r
}

// setKeyTypes edits the configuration file and reloads the agent.
func (e *env) setKeyTypes(global, context string) {
	e.t.Helper()
	e.configure(func(cfg *config.Config) { cfg.Agent.KeyType, cfg.Contexts["test"].KeyType = global, context })
}

func (e *env) configure(edit func(*config.Config)) {
	e.t.Helper()
	cfg, err := config.Load(e.cfgPath)
	if err != nil {
		e.t.Fatal(err)
	}
	edit(cfg)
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

const (
	p384  = ssh.KeyAlgoECDSA384
	edKey = ssh.KeyAlgoED25519
)

// sign gets a new certificate, as if any earlier one had expired.
func (e *env) sign(principal string) (*certEntry, error) {
	cs := e.agent.contexts["test"]
	cs.mu.Lock()
	clear(cs.certs)
	cs.mu.Unlock()
	return e.agent.ensure(cs, []string{principal}, "host")
}

func (e *env) mustSign(principal, keyType string) {
	e.t.Helper()
	c, err := e.sign(principal)
	if err != nil {
		e.t.Fatal(err)
	}
	if c.cert.Key.Type() != keyType || c.signer.PublicKey().Type() != keyType {
		e.t.Fatalf("certificate for a %s key, want %s", c.cert.Key.Type(), keyType)
	}
}

func TestFallbackWhileTheRoleRefusesP384(t *testing.T) {
	e := newEnv(t, nil)
	logs := captureLog(e)
	now := time.Now()
	e.agent.now = func() time.Time { return now }
	ca := &roleCA{allowed: []string{edKey}}
	useRole(e, ca)

	e.mustSign("env:infra", edKey)
	ca.expect(t, p384, edKey)
	st := contextStatus(e)
	const warning = `context "test" uses an ed25519 key in memory because its signing role "human" refuses ecdsa-p384; ` +
		`add "ec": 384 to the role's allowed_user_key_lengths, because certssh 1.0 removes this fallback`
	if st.KeyWarning != warning || st.KeyType != "ed25519" || st.KeyStorage != config.KeyMemory || len(st.Denied) != 0 {
		t.Fatalf("status %+v", st)
	}
	if got := logs.String(); !strings.Contains(got, "level=WARN") || strings.Count(got, "certssh 1.0 removes this fallback") != 1 {
		t.Fatalf("log:\n%s", got)
	}

	// The answer is remembered, for every principal.
	now = now.Add(fallbackFor - time.Second)
	e.mustSign("env:infra", edKey)
	e.mustSign("env:public", edKey)
	ca.expect(t, edKey, edKey)
	// Then P-384 is asked for again, once.
	now = now.Add(time.Second)
	e.mustSign("env:infra", edKey)
	e.mustSign("env:public", edKey)
	ca.expect(t, p384, edKey, edKey)

	// Nothing but time passes between the role allowing P-384 and its use.
	ca.allowed = []string{p384, edKey}
	now = now.Add(fallbackFor)
	e.mustSign("env:infra", p384)
	e.mustSign("env:public", p384)
	ca.expect(t, p384, p384)
	if st := contextStatus(e); st.KeyWarning != "" || st.KeyType != "ecdsa-p384" {
		t.Fatalf("status %+v", st)
	}

	// A role that swaps one type for the other needs no waiting.
	ca.allowed = []string{edKey}
	e.mustSign("env:infra", edKey)
	ca.allowed = []string{p384}
	e.mustSign("env:infra", p384)
	ca.expect(t, p384, edKey, edKey, p384)

	// A role that takes neither gets one request of each.
	ca.allowed = nil
	_, err := e.sign("env:infra")
	if !errors.Is(err, backend.ErrKeyRefused) || !strings.Contains(err.Error(), "refused ed25519 too") || !strings.Contains(err.Error(), `"ec": 384`) {
		t.Fatalf("got %v", err)
	}
	if _, err := e.sign("env:infra"); err == nil {
		t.Fatal("got a certificate")
	}
	ca.expect(t, p384, edKey)
	if st := contextStatus(e); st.KeyWarning != "" || len(st.Denied) != 1 {
		t.Fatalf("status %+v", st)
	}
}

// Certificates for the fallback key outlive the fallback, and status says so.
func TestStatusShowsOldFallbackCertificates(t *testing.T) {
	e := newEnv(t, nil)
	ca := &roleCA{allowed: []string{edKey}}
	useRole(e, ca)
	e.mustSign("env:infra", edKey)
	ca.allowed = []string{p384}
	cs := e.agent.contexts["test"]
	if _, err := e.agent.ensure(cs, []string{"env:public"}, "host"); err != nil {
		t.Fatal(err)
	}
	if st := contextStatus(e); st.KeyType != "ecdsa-p384" || !strings.Contains(st.KeyWarning, "certificates for an earlier ed25519 key") {
		t.Fatalf("status %+v", st)
	}
	e.mustSign("env:infra", p384)
	if st := contextStatus(e); st.KeyWarning != "" {
		t.Fatalf("status %+v", st)
	}
}

func TestNewLoginAsksForP384Again(t *testing.T) {
	e := newEnv(t, nil)
	ca := &roleCA{allowed: []string{edKey}}
	useRole(e, ca)
	e.mustSign("env:infra", edKey)
	e.login(config.PersonaHuman)
	e.mustSign("env:infra", edKey)
	ca.expect(t, p384, edKey, p384, edKey)
}

func TestConcurrentConnectionsShareTheFallbackKey(t *testing.T) {
	e := newEnv(t, nil)
	ca := &roleCA{allowed: []string{edKey}}
	useRole(e, ca)
	cs := e.agent.contexts["test"]
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			if _, err := e.agent.ensure(cs, []string{[]string{"env:infra", "env:public"}[i%2]}, "host"); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	certs := cs.cached(e.agent.now())
	if len(certs) != 2 || certs[0].signer != certs[1].signer || len(ca.requests()) > 4 {
		t.Fatalf("certificates %v after requests %v", certs, ca.requests())
	}
}

func TestOnlyARefusedKeyTypeFallsBack(t *testing.T) {
	for _, fail := range []error{
		fmt.Errorf("%w by policy", backend.ErrDenied),
		fmt.Errorf("%w: env:infra is not a valid value for valid_principals", backend.ErrDenied),
		backend.ErrSessionExpired, context.DeadlineExceeded, errors.New("connection refused"),
	} {
		e := newEnv(t, nil)
		ca := &roleCA{fail: fail}
		useRole(e, ca)
		if _, err := e.sign("env:infra"); !errors.Is(err, fail) {
			t.Fatalf("got %v, want %v", err, fail)
		}
		ca.expect(t, p384)
		if st := contextStatus(e); st.KeyWarning != "" || st.KeyType != "ecdsa-p384" {
			t.Fatalf("%v: status %+v", fail, st)
		}

		// Nor does it end a fallback, or keep it from ending.
		ca.fail, ca.allowed = nil, []string{edKey}
		now := time.Now().Add(deniedFor)
		e.agent.now = func() time.Time { return now }
		e.mustSign("env:infra", edKey)
		ca.fail = fail
		if _, err := e.sign("env:public"); !errors.Is(err, fail) {
			t.Fatalf("got %v, want %v", err, fail)
		}
		ca.expect(t, p384, edKey, edKey)
		if st := contextStatus(e); st.KeyType != "ed25519" {
			t.Fatalf("%v: status %+v", fail, st)
		}
	}
}

func TestFallbackSetting(t *testing.T) {
	on, off := new(bool), new(bool)
	*on = true
	e := newEnv(t, nil)
	ca := &roleCA{allowed: []string{edKey}}
	useRole(e, ca)
	inner := ca.Backend
	for _, tc := range []struct {
		global, context     string
		globalSet, override *bool
		want                bool
	}{
		{"", "", nil, nil, true},
		{"ecdsa-p384", "", nil, nil, false},
		{"", "ecdsa-p384", nil, nil, false},
		{"ed25519", "ecdsa-p384", nil, nil, false},
		{"", "", off, nil, false},
		{"", "", off, on, true},
		{"", "", nil, off, false},
		{"", "", on, off, false},
		{"ecdsa-p384", "", on, nil, true},
		{"", "ecdsa-p384", nil, on, true},
	} {
		e.configure(func(cfg *config.Config) {
			c := cfg.Contexts["test"]
			cfg.Agent.KeyType, cfg.Agent.KeyTypeFallback = tc.global, tc.globalSet
			c.KeyType, c.KeyTypeFallback = tc.context, tc.override
		})
		ca = &roleCA{Backend: inner, allowed: []string{edKey}}
		cs := e.agent.contexts["test"]
		cs.mu.Lock()
		cs.backend, cs.denied = ca, map[string]deniedEntry{}
		cs.mu.Unlock()
		_, err := e.sign("env:infra")
		if (err == nil) != tc.want {
			t.Fatalf("%+v: %v", tc, err)
		}
		if tc.want {
			ca.expect(t, p384, edKey)
			e.login(config.PersonaHuman)
		} else {
			ca.expect(t, p384)
		}
	}
}

// Turning the fallback off takes effect at once, also for certificates held.
func TestTurningTheFallbackOff(t *testing.T) {
	e := newEnv(t, nil)
	ca := &roleCA{allowed: []string{edKey}}
	useRole(e, ca)
	e.mustSign("env:infra", edKey)
	e.setKeyTypes("ecdsa-p384", "")
	if st := contextStatus(e); len(st.Certificates) != 0 || st.KeyWarning != "" || st.KeyType != "ecdsa-p384" {
		t.Fatalf("status %+v", st)
	}
	if _, err := e.sign("env:infra"); !errors.Is(err, backend.ErrKeyRefused) {
		t.Fatalf("got %v", err)
	}
	e.setKeyTypes("", "")
	e.mustSign("env:infra", edKey) // the refusal in between is forgotten
}

func TestExplicitKeyTypeIsNotRetriedWithAnother(t *testing.T) {
	e := newEnv(t, func(cfg *config.Config) { cfg.Agent.KeyType = "ecdsa-p384" })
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
