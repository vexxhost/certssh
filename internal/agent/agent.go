// Package agent implements certssh's SSH agent. It holds one key per
// context, learns from OpenSSH's session-bind extension which host each
// connection is for, signs the matching certificate on demand, and offers
// keys added with ssh-add and keys from an upstream agent alongside.
package agent

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"gopkg.in/yaml.v3"

	"github.com/vexxhost/certssh/internal/backend"
	"github.com/vexxhost/certssh/internal/backends"
	"github.com/vexxhost/certssh/internal/config"
	"github.com/vexxhost/certssh/internal/knownhosts"
	"github.com/vexxhost/certssh/internal/profile"
	"github.com/vexxhost/certssh/internal/session"
)

// Version is reported in status; set by the main package.
var Version = "dev"

// Options configures an Agent.
type Options struct {
	ConfigPath string
	Socket     string
	// Upstream overrides the configured upstream agent; "none" disables it.
	Upstream   string
	KnownHosts string
	// SystemKnownHosts is the machine-wide known_hosts file, read after
	// KnownHosts; "none" disables it. Empty finds it again every minute,
	// since an administrator may install it after the agent started.
	SystemKnownHosts string
	Sessions         session.Store
	Logger           *slog.Logger
	// Open creates backends; tests replace it.
	Open func(name string, c *config.Context) (backend.Backend, error)
	// OpenURL opens a login URL for agent.login_on_demand; nil disables
	// logging in from the agent.
	OpenURL func(string) error
	Now     func() time.Time
}

// Agent is the running agent.
type Agent struct {
	opts       Options
	log        *slog.Logger
	knownHosts string
	now        func() time.Time

	mu       sync.RWMutex
	cfg      *config.Config
	contexts map[string]*contextState
	upstream string

	keyring agent.ExtendedAgent
	lockMu  sync.Mutex
	locked  bool

	signs atomic.Int64
	conns atomic.Uint64

	sysKnownHostsMu sync.Mutex
	sysKnownHosts   string
	sysKnownHostsAt time.Time
}

// New loads the configuration and returns an agent ready to serve.
func New(opts Options) (*Agent, error) {
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if opts.Open == nil {
		opts.Open = backends.Open
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.KnownHosts == "" {
		opts.KnownHosts = config.KnownHostsFile()
	}
	if opts.Sessions.Dir == "" {
		opts.Sessions = session.Store{Dir: filepath.Join(config.Dir(), "sessions")}
	}
	a := &Agent{
		opts:       opts,
		log:        opts.Logger,
		knownHosts: opts.KnownHosts,
		now:        opts.Now,
		contexts:   map[string]*contextState{},
		keyring:    agent.NewKeyring().(agent.ExtendedAgent),
	}
	if err := a.Reload(); err != nil {
		return nil, err
	}
	return a, nil
}

// Reload rereads the configuration. Contexts whose settings are unchanged
// keep their key and certificates.
func (a *Agent) Reload() error {
	cfg, err := config.Load(a.opts.ConfigPath)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	next := map[string]*contextState{}
	kept := map[*contextState]keySettings{}
	for name, c := range cfg.Contexts {
		want, err := keySettingsFor(cfg, c)
		if err != nil {
			return fmt.Errorf("context %q: %w", name, err)
		}
		if old := a.contexts[name]; old != nil && sameContext(old.cfg, c) {
			next[name], kept[old] = old, want
			continue
		}
		b, err := a.opts.Open(name, c)
		if err != nil {
			return fmt.Errorf("context %q: %w", name, err)
		}
		cs, err := newContextState(name, c, b, a.opts.Sessions)
		if err != nil {
			return fmt.Errorf("context %q: %w", name, err)
		}
		cs.settings = want
		next[name] = cs
	}
	// Nothing can fail from here on, so a bad configuration changes nothing.
	for _, old := range a.contexts {
		old.mu.Lock()
		old.personal = nil
		if want, ok := kept[old]; ok {
			old.sessionMod = time.Time{}
			old.hostCAs = nil
			old.configureKeyLocked(want)
		} else {
			// A connection may still be waiting to use it.
			old.retired = true
			old.dropKeyLocked()
			old.certs = map[string]*certEntry{}
		}
		old.mu.Unlock()
	}
	a.cfg, a.contexts = cfg, next
	a.upstream = a.resolveUpstream(cfg)
	return nil
}

func sameContext(a, b *config.Context) bool {
	ya, errA := yaml.Marshal(a)
	yb, errB := yaml.Marshal(b)
	if errA != nil || errB != nil || string(ya) != string(yb) {
		return false
	}
	pa, _, errA := a.LoadProfiles()
	pb, _, errB := b.LoadProfiles()
	return errA == nil && errB == nil && fmt.Sprint(pa) == fmt.Sprint(pb)
}

func (a *Agent) resolveUpstream(cfg *config.Config) string {
	up := a.opts.Upstream
	if up == "" {
		up = cfg.Agent.Upstream
	}
	if up == "" {
		up = os.Getenv("SSH_AUTH_SOCK")
		// Another user's certssh pipe (or a stale value) is never an
		// upstream: only this user's agent can open it.
		if isAgentPipe(up) && !a.isOwnSocket(up) {
			up = ""
		}
	}
	if up == "none" {
		return ""
	}
	if up != "" {
		up = config.Expand(up)
		if a.isOwnSocket(up) {
			up = ""
		}
	}
	// SSH_AUTH_SOCK usually points at certssh itself; on Windows the system
	// agent still answers on its well-known pipe.
	if up == "" && defaultUpstream != "" && !a.isOwnSocket(defaultUpstream) {
		up = defaultUpstream
	}
	return up
}

func (a *Agent) isOwnSocket(p string) bool {
	return SameSocket(p, a.opts.Socket)
}

// SameSocket reports whether two agent socket paths (or named pipes) name
// the same endpoint.
func SameSocket(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	if samePath(a, b) {
		return true
	}
	// Opening a named pipe to compare it would connect to it.
	if isPipe(a) || isPipe(b) {
		return false
	}
	fa, errA := os.Stat(a)
	fb, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(fa, fb)
}

func (a *Agent) snapshot() (*config.Config, []*contextState, string) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	var list []*contextState
	for _, n := range a.cfg.Names() {
		list = append(list, a.contexts[n])
	}
	return a.cfg, list, a.upstream
}

// knownHostsFiles are the user's known_hosts, then the system's.
func (a *Agent) knownHostsFiles() []string {
	files := []string{a.knownHosts}
	if sys := a.systemKnownHosts(); sys != "" {
		files = append(files, sys)
	}
	return files
}

// systemKnownHosts is the machine-wide known_hosts file, or "" when there is
// none an administrator controls.
func (a *Agent) systemKnownHosts() string {
	switch sys := a.opts.SystemKnownHosts; sys {
	case "none":
		return ""
	case "":
	default:
		return sys
	}
	a.sysKnownHostsMu.Lock()
	defer a.sysKnownHostsMu.Unlock()
	if now := time.Now(); now.Sub(a.sysKnownHostsAt) > time.Minute {
		a.sysKnownHosts, a.sysKnownHostsAt = config.SystemKnownHostsFile(), now
	}
	return a.sysKnownHosts
}

func (a *Agent) caKeysFromKnownHosts(context string) []ssh.PublicKey {
	var keys []ssh.PublicKey
	for _, f := range a.knownHostsFiles() {
		keys = append(keys, knownhosts.CAKeys(f, context)...)
	}
	return keys
}

// Signs returns how many certificates the agent has requested from CAs.
func (a *Agent) Signs() int64 { return a.signs.Load() }

// Listen creates the agent socket (a named pipe on Windows) that only the
// current user can use, refusing to take over one another agent is serving.
func Listen(path string) (net.Listener, error) {
	return listen(path)
}

// certTime converts an OpenSSH certificate timestamp; "forever" maps to the
// largest time a Unix timestamp can hold.
func certTime(v uint64) time.Time {
	if v > math.MaxInt64 {
		v = math.MaxInt64
	}
	return time.Unix(int64(v), 0) //nolint:gosec // bounded above
}

// Serve accepts connections until the listener is closed.
func (a *Agent) Serve(l net.Listener) error {
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go a.handle(c)
	}
}

func (a *Agent) handle(c net.Conn) {
	cc := &conn{a: a, id: a.conns.Add(1)}
	defer cc.close()
	defer c.Close()
	if err := agent.ServeAgent(cc, c); !errors.Is(err, io.EOF) {
		a.log.Debug("agent connection ended", "conn", cc.id, "error", err)
	}
}

// HostPrincipalsExtension is the default host-certificate extension listing,
// in order of preference and separated by commas, the user principals the host
// accepts. OpenSSH ignores extensions it does not know. A context may override
// the name with principals_extension (config.Context.PrincipalsExtension).
const HostPrincipalsExtension = "certssh-principals@vexxhost.com"

// resolution is what the agent decided about a connection's host.
type resolution struct {
	cs         *contextState
	principals []string
	// hinted are principals the host certificate lists, tried in order
	// one certificate at a time.
	hinted  []string
	profile string
	names   []string
	// identified means the host's names come from a host certificate
	// signed by the context's host CA, or from known_hosts.
	identified bool
	// reason explains the outcome for the debug log.
	reason string
}

// resolve works out which context and principals a host needs. An empty
// persona means each context's session persona.
func (a *Agent) resolve(hostKey ssh.PublicKey, persona string) resolution {
	_, contexts, _ := a.snapshot()
	personaFor := func(cs *contextState) string {
		if persona != "" {
			return persona
		}
		return cs.persona()
	}
	certReason := "plain host key"
	if cert, ok := hostKey.(*ssh.Certificate); ok && cert.CertType == ssh.HostCert {
		certReason = "host certificate signed by a CA no context trusts (" + ssh.FingerprintSHA256(cert.SignatureKey) + ")"
		for _, cs := range contexts {
			if !signedBy(cert, a.hostCAKeys(cs)) {
				continue
			}
			if !certValid(cert, a.now()) {
				certReason = "host certificate from " + cs.name + "'s CA is invalid or expired"
				continue
			}
			names := cert.ValidPrincipals
			persona := personaFor(cs)
			if hinted := cs.hintedPrincipals(persona, cert); len(hinted) > 0 {
				return resolution{cs: cs, hinted: hinted, profile: "(host certificate)", names: names, identified: true,
					reason: "host certificate lists " + strings.Join(hinted, ",")}
			}
			principals, prof := cs.principalsFor(persona, names)
			if principals == nil {
				return resolution{cs: cs, names: names, reason: fmt.Sprintf(
					"host certificate from %s lists no principal for persona %s, and no profile matches %v", cs.name, persona, names)}
			}
			return resolution{cs: cs, principals: principals, profile: prof, names: names, identified: true,
				reason: "profile " + prof}
		}
	}
	key := hostKey
	if cert, ok := key.(*ssh.Certificate); ok {
		key = cert.Key
	}
	var names []string
	for _, f := range a.knownHostsFiles() {
		names = append(names, knownhosts.HostsFor(f, key)...)
	}
	if len(names) == 0 {
		return resolution{reason: certReason + ", and the key is not in " + strings.Join(a.knownHostsFiles(), " or ")}
	}
	for _, cs := range contexts {
		persona := personaFor(cs)
		if _, ok := profile.Match(cs.profiles, persona, names...); !ok {
			continue
		}
		if principals, prof := cs.principalsFor(persona, names); principals != nil {
			return resolution{cs: cs, principals: principals, profile: prof, names: names, identified: true,
				reason: "known_hosts name matches profile " + prof}
		}
	}
	return resolution{names: names, reason: fmt.Sprintf("%s; known_hosts names %v match no profile", certReason, names)}
}

// Explanation is what the agent would do for a host presenting a key.
type Explanation struct {
	// Recognised reports whether the agent would sign and offer a
	// certificate for this host.
	Recognised bool
	Context    string
	// Candidates are principals listed by the host certificate, tried one
	// certificate at a time in this order.
	Candidates []string
	// Principals go together in one certificate (from a profile).
	Principals []string
	Profile    string
	// Names are the host names the decision was based on.
	Names  []string
	Reason string
}

// Explain resolves a host key the way the agent does after a session-bind.
// An empty persona means each context's session persona.
func (a *Agent) Explain(hostKey ssh.PublicKey, persona string) Explanation {
	res := a.resolve(hostKey, persona)
	e := Explanation{
		Recognised: res.identified,
		Candidates: res.hinted,
		Principals: res.principals,
		Profile:    res.profile,
		Names:      res.names,
		Reason:     res.reason,
	}
	if res.cs != nil {
		e.Context = res.cs.name
	}
	return e
}

func signedBy(cert *ssh.Certificate, cas []ssh.PublicKey) bool {
	want := cert.SignatureKey.Marshal()
	for _, k := range cas {
		if string(k.Marshal()) == string(want) {
			return true
		}
	}
	return false
}

// certValid checks the host certificate's signature and validity period.
func certValid(cert *ssh.Certificate, t time.Time) bool {
	if len(cert.ValidPrincipals) == 0 {
		return false
	}
	checker := ssh.CertChecker{Clock: func() time.Time { return t }}
	return checker.CheckCert(cert.ValidPrincipals[0], cert) == nil
}
