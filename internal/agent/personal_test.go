package agent

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/vexxhost/certssh/internal/backend"
	"github.com/vexxhost/certssh/internal/config"
	"github.com/vexxhost/certssh/internal/keytype"
)

type personalBackend struct {
	backend.Backend
	key                  ssh.Signer
	second               ssh.Signer // another enrolled key, if set
	warnings             []string
	lists, signs, logins atomic.Int32
	renews               atomic.Int32
	denied               bool
	beforeSign           func()
	beforeRefresh        func()
}

func (p *personalBackend) PersonalKeys(context.Context, *backend.Session) ([]backend.PersonalKey, []string, error) {
	p.lists.Add(1)
	keys := []backend.PersonalKey{{Name: "work", Version: 1, Owner: "owner", PublicKey: p.key.PublicKey()}}
	if p.second != nil {
		keys = append(keys, backend.PersonalKey{Name: "second", Version: 1, Owner: "owner", PublicKey: p.second.PublicKey()})
	}
	return keys, p.warnings, nil
}

func (p *personalBackend) SignPersonal(_ context.Context, _ *backend.Session, k backend.PersonalKey, data []byte, _ agent.SignatureFlags) (*ssh.Signature, error) {
	p.signs.Add(1)
	if p.beforeSign != nil {
		p.beforeSign()
	}
	if p.denied {
		return nil, backend.ErrDenied
	}
	if k.Name == "second" {
		return p.second.Sign(rand.Reader, data)
	}
	return p.key.Sign(rand.Reader, data)
}

func (p *personalBackend) Login(ctx context.Context, persona string, opts backend.LoginOptions) (*backend.Session, error) {
	p.logins.Add(1)
	if !opts.Silent {
		return nil, errors.New("interactive login unexpected")
	}
	if p.beforeRefresh != nil {
		p.beforeRefresh()
	}
	return p.Backend.Login(ctx, persona, opts)
}

func (p *personalBackend) Renew(ctx context.Context, sess *backend.Session) (*backend.Session, error) {
	p.renews.Add(1)
	if p.beforeRefresh != nil {
		p.beforeRefresh()
	}
	return p.Backend.Renew(ctx, sess)
}

func personalEnv(t *testing.T) (*env, *personalBackend) {
	t.Helper()
	e := newEnv(t, nil)
	cs := e.agent.contexts["test"]
	signer, _ := newSigner(t)
	p := &personalBackend{Backend: cs.backend, key: signer}
	cs.backend = p
	cs.cfg.PersonalKeys = &config.PersonalKeys{TransitMount: "ssh-keys", IndexMount: "secret"}
	return e, p
}

func TestPersonalOpenSSH(t *testing.T) {
	requireSSH(t)
	t.Run("ed25519", func(t *testing.T) {
		e, p := personalEnv(t)
		checkPersonalOpenSSH(t, e, p)
	})
	t.Run("ecdsa-p384", func(t *testing.T) {
		e, p := personalEnv(t)
		var err error
		if p.key, err = keytype.ECDSAP384.Generate(); err != nil {
			t.Fatal(err)
		}
		checkPersonalOpenSSH(t, e, p)
	})
}

// Moving to P-384 one server at a time: both keys are offered, and a server
// that knows only one of them accepts it.
func TestMixedPersonalKeyTypes(t *testing.T) {
	requireSSH(t)
	e, p := personalEnv(t)
	var err error
	if p.second, err = keytype.ECDSAP384.Generate(); err != nil {
		t.Fatal(err)
	}
	p.warnings = []string{"personal key \"future\" is not supported"}
	logs := captureLog(e)
	for i, known := range []ssh.Signer{p.key, p.second} {
		srv, _ := e.server([]string{"outside"}, "", known.PublicKey(), true)
		if err := e.ssh(srv, "outside"); err != nil {
			t.Fatalf("server that knows only %s: %v", known.PublicKey().Type(), err)
		}
		// The key the server does not know came first, or there was none.
		if got := srv.tries(); len(got) != i+1 {
			t.Fatalf("server that knows only %s was offered %v", known.PublicKey().Type(), got)
		}
	}
	st := contextStatus(e)
	if len(st.PersonalKeys) != 2 || !slices.Equal(st.PersonalWarnings, p.warnings) {
		t.Fatalf("status %+v", st)
	}
	e.agent.contexts["test"].personal = nil // as after a minute
	contextStatus(e)
	if n := strings.Count(logs.String(), "is not supported"); n != 1 {
		t.Fatalf("warned %d times:\n%s", n, logs)
	}
}

func checkPersonalOpenSSH(t *testing.T, e *env, p *personalBackend) {
	t.Helper()
	srv, _ := e.server([]string{"outside"}, "", p.key.PublicKey(), true)
	if err := e.ssh(srv, "outside"); err != nil {
		t.Fatal(err)
	}
	if p.signs.Load() != 1 {
		t.Fatal("expected personal signing")
	}
	managed, _ := e.server([]string{"infra-1"}, "env:infra", nil, true)
	if err := e.ssh(managed, "infra-1"); err != nil {
		t.Fatal(err)
	}
	if got := managed.tries(); len(got) != 1 || got[0] != "cert:env:infra" {
		t.Fatalf("certificate did not take priority: %v", got)
	}
	if p.lists.Load() != 1 {
		t.Fatal("expected discovery to be cached")
	}
}

func authData(b Bind, k ssh.PublicKey) []byte {
	return ssh.Marshal(struct {
		Session               []byte
		Message               byte
		User, Service, Method string
		Signed                byte
		Algorithm             string
		Key, Host             []byte
	}{b.SessionID, 50, "tester", "ssh-connection", "publickey-hostbound-v00@openssh.com", 1, k.Type(), k.Marshal(), b.HostKey.Marshal()})
}

func TestPersonalBoundLoginOnly(t *testing.T) {
	e, p := personalEnv(t)
	checkBoundLoginOnly(t, e, p)
}

func TestDelegatedBoundLoginOnly(t *testing.T) {
	e, p := personalEnv(t)
	cfg := e.agent.contexts["test"].cfg
	cfg.DelegatedKeys, cfg.PersonalKeys = cfg.PersonalKeys, nil
	e.agent.cfg.Agent.AllowForwarded = true
	if keys, err := (&conn{a: e.agent}).List(); err != nil || len(keys) != 0 || p.lists.Load() != 0 {
		t.Fatalf("human used delegated keys: %v, %v", keys, err)
	}
	e.login(config.PersonaAgent)
	forwarded, done := e.bindTo(t, e.hostCert(t, "outside"), true)
	defer done()
	if keys, err := forwarded.List(); err != nil || len(keys) != 0 || p.lists.Load() != 0 {
		t.Fatalf("forwarded connection discovered delegated keys: %v, %v", keys, err)
	}
	checkBoundLoginOnly(t, e, p)
}

func checkBoundLoginOnly(t *testing.T, e *env, p *personalBackend) {
	t.Helper()
	c := &conn{a: e.agent}
	key := p.key.PublicKey()
	b := Bind{SessionID: []byte("session"), HostKey: e.hostCA.PublicKey()}
	data := authData(b, key)
	if keys, err := c.List(); err != nil || len(keys) != 1 {
		t.Fatalf("list: %v %v", keys, err)
	}
	reject := func(input []byte) {
		t.Helper()
		if _, err := c.Sign(key, input); err == nil {
			t.Fatal("signed unexpected data")
		}
	}
	reject(data)
	c.binds = []Bind{b}
	reject([]byte("arbitrary"))
	reject(authData(Bind{SessionID: []byte("other"), HostKey: b.HostKey}, key))
	reject(authData(Bind{SessionID: b.SessionID, HostKey: e.userCA.PublicKey()}, key))
	reject(authData(b, e.userCA.PublicKey()))
	reject(append(data, 0))
	c.binds = []Bind{{Forwarding: true}, b}
	reject(data)
	if p.signs.Load() != 0 {
		t.Fatal("invalid request reached signer")
	}
	c.binds = []Bind{b}
	sig, err := c.Sign(key, data)
	if err != nil || key.Verify(data, sig) != nil {
		t.Fatalf("valid hostbound login: %v", err)
	}
	if err := c.Lock([]byte("test")); err != nil {
		t.Fatal(err)
	}
	if err := c.Unlock([]byte("test")); err != nil {
		t.Fatal(err)
	}
	reject(data)
	if _, err := c.List(); err != nil {
		t.Fatal(err)
	}
	if err := e.store.Delete("test"); err != nil {
		t.Fatal(err)
	}
	reject(data)
	if p.signs.Load() != 1 {
		t.Fatal("signed after invalidation")
	}
}

func TestDelegatedOfferBoundToLogin(t *testing.T) {
	e, p := personalEnv(t)
	cfg := e.agent.contexts["test"].cfg
	cfg.DelegatedKeys = cfg.PersonalKeys
	b := Bind{SessionID: []byte("session"), HostKey: e.hostCA.PublicKey()}
	c := &conn{a: e.agent, binds: []Bind{b}}
	key := p.key.PublicKey()
	sess, err := e.store.Load("test")
	if err != nil {
		t.Fatal(err)
	}
	// Simulate atomic session replacements within one filesystem clock tick.
	mod := e.store.ModTime("test")
	switchLogin := func(persona, token string) {
		t.Helper()
		sess.Persona, sess.Token = persona, token
		if err := e.store.Save(sess); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(e.store.Path("test"), mod, mod); err != nil {
			t.Fatal(err)
		}
	}
	offer := func(want int32) {
		t.Helper()
		if keys, err := c.List(); err != nil || len(keys) != 1 || p.lists.Load() != want {
			t.Fatalf("expected discovery %d, got %d: %v, %v", want, p.lists.Load(), keys, err)
		}
	}
	reject := func() {
		t.Helper()
		if sig, err := c.Sign(key, authData(b, key)); sig != nil || !errors.Is(err, errStalePersonal) {
			t.Fatalf("stale offer: %v, %v", sig, err)
		}
	}
	offer(1)
	switchLogin(config.PersonaAgent, sess.Token)
	reject()
	offer(2)
	switchLogin(config.PersonaAgent, "next")
	reject()
	offer(3)
	p.beforeSign = func() { switchLogin(config.PersonaHuman, "human") }
	reject()
	if p.signs.Load() != 1 {
		t.Fatal("expected only the in-flight request to reach the signer")
	}
}

func TestDelegatedExpiryRequiresExplicitLogin(t *testing.T) {
	e, p := personalEnv(t)
	cfg := e.agent.contexts["test"].cfg
	cfg.DelegatedKeys = cfg.PersonalKeys
	cfg.Login = map[string]config.Login{config.PersonaHuman: {Method: "wam"}}
	e.agent.cfg.Agent.LoginOnDemand = ptr(true)
	e.agent.opts.OpenURL = func(string) error { return nil }
	now := time.Now()
	e.agent.now = func() time.Time { return now }
	sess := &backend.Session{Context: "test", Persona: config.PersonaAgent, Token: "agent", Renewable: true,
		IssuedAt: now.Add(-29*time.Minute - 30*time.Second), ExpiresAt: now.Add(30 * time.Second)}
	if err := e.store.Save(sess); err != nil {
		t.Fatal(err)
	}
	// The local CA refuses agent:infra. Fall back to delegated keys without
	// either certificate signing or key discovery renewing this login.
	b := Bind{SessionID: []byte("session"), HostKey: e.hostCert(t, "infra-1").PublicKey()}
	c := &conn{a: e.agent, binds: []Bind{b}}
	if keys, err := c.List(); err != nil || len(keys) != 1 || keys[0].Comment != "work" || e.agent.Signs() != 1 {
		t.Fatalf("expected delegated key after CA refusal: %v, %v", keys, err)
	}
	now = sess.ExpiresAt // discovery would otherwise be cached for another 30s
	key := p.key.PublicKey()
	if _, err := c.Sign(key, authData(b, key)); !errors.Is(err, errStalePersonal) || p.signs.Load() != 0 {
		t.Fatalf("expired session reached signer: %v", err)
	}
	empty := func() {
		t.Helper()
		if keys, err := c.List(); err != nil || len(keys) != 0 {
			t.Fatalf("expected no keys: %v, %v", keys, err)
		}
	}
	empty()
	if err := e.store.Delete("test"); err != nil {
		t.Fatal(err)
	}
	empty()
	if p.logins.Load() != 0 || p.renews.Load() != 0 || p.lists.Load() != 1 {
		t.Fatal("delegated session triggered implicit login, renewal or stale discovery")
	}
}

func TestHumanRefreshPreservesNewDelegatedLogin(t *testing.T) {
	for _, method := range []string{"silent", "renew"} {
		t.Run(method, func(t *testing.T) {
			e, p := personalEnv(t)
			cfg := e.agent.contexts["test"].cfg
			cfg.DelegatedKeys = cfg.PersonalKeys
			cfg.Login = map[string]config.Login{config.PersonaHuman: {Method: "wam"}}
			e.agent.cfg.Agent.LoginOnDemand = ptr(true)
			now := time.Now()
			sess := &backend.Session{Context: "test", Persona: config.PersonaHuman, Token: "human", Renewable: true,
				IssuedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Minute)}
			if method == "silent" {
				sess.ExpiresAt = now
			}
			if err := e.store.Save(sess); err != nil {
				t.Fatal(err)
			}
			p.beforeRefresh = func() { e.login(config.PersonaAgent) }
			c := &conn{a: e.agent, binds: []Bind{{HostKey: e.hostCA.PublicKey()}}}
			if keys, err := c.List(); err != nil || len(keys) != 0 || p.lists.Load() != 0 {
				t.Fatalf("stale discovery: %v, %v", keys, err)
			}
			if current, err := e.store.Load("test"); err != nil || current.Persona != config.PersonaAgent {
				t.Fatalf("delegated login did not survive human refresh: %v", err)
			}
		})
	}
}

func TestPersonalNoFallbackOnDenialOrLogout(t *testing.T) {
	e, p := personalEnv(t)
	signer, priv := newSigner(t)
	p.key = signer
	b := Bind{SessionID: []byte("session"), HostKey: e.hostCA.PublicKey()}
	c := &conn{a: e.agent, binds: []Bind{b}}
	if err := c.Add(agent.AddedKey{PrivateKey: priv}); err != nil {
		t.Fatal(err)
	}
	try := func(want error) {
		t.Helper()
		keys, err := c.List()
		if err != nil || len(keys) != 1 || keys[0].Comment != "work" {
			t.Fatalf("duplicate identity: %v, %v", keys, err)
		}
		key := signer.PublicKey()
		if sig, err := c.Sign(key, authData(b, key)); sig != nil || !errors.Is(err, want) {
			t.Fatalf("signature %v, error %v, want refusal: %v", sig, err, want)
		}
	}
	p.denied = true
	try(backend.ErrDenied)
	p.denied = false
	p.beforeSign = func() {
		if err := e.store.Delete("test"); err != nil {
			t.Fatal(err)
		}
	}
	try(errStalePersonal)
}

func TestPersonalRefreshAndPersona(t *testing.T) {
	e, p := personalEnv(t)
	now := time.Now()
	e.agent.now = func() time.Time { return now }
	list := func(want int) {
		t.Helper()
		keys, err := (&conn{a: e.agent}).List()
		if err != nil || len(keys) != want {
			t.Errorf("wanted %d keys, got %v: %v", want, keys, err)
		}
	}
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() { list(1) })
	}
	wg.Wait()
	if p.lists.Load() != 1 {
		t.Fatal("didn't share concurrent discovery")
	}
	now = now.Add(time.Minute)
	list(1)
	if p.lists.Load() != 2 {
		t.Fatal("did not refresh after one minute")
	}
	e.login(config.PersonaAgent)
	cs := e.agent.contexts["test"]
	cs.sessionMod = time.Time{}
	list(0)
	if p.lists.Load() != 2 {
		t.Fatal("agent persona used personal provider")
	}
}

func TestPersonalWAMOnlyOnDirectLogin(t *testing.T) {
	e, p := personalEnv(t)
	cs := e.agent.contexts["test"]
	enabled := true
	e.agent.cfg.Agent.LoginOnDemand = &enabled
	cs.cfg.Login = map[string]config.Login{config.PersonaHuman: {Method: "wam"}}
	if err := e.store.Delete("test"); err != nil {
		t.Fatal(err)
	}
	c := &conn{a: e.agent}
	if keys, err := c.List(); err != nil || len(keys) != 0 || p.logins.Load() != 0 {
		t.Fatal("passive listing attempted login")
	}
	c.binds = []Bind{{HostKey: e.hostCA.PublicKey()}}
	if keys, err := c.List(); err != nil || len(keys) != 1 || p.logins.Load() != 1 {
		t.Fatalf("direct WAM login: %v %v", keys, err)
	}
}
