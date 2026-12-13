package main

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/vexxhost/certssh/internal/agent"
	"github.com/vexxhost/certssh/internal/backend"
	"github.com/vexxhost/certssh/internal/backends"
	"github.com/vexxhost/certssh/internal/browser"
	"github.com/vexxhost/certssh/internal/config"
	"github.com/vexxhost/certssh/internal/hostca"
	"github.com/vexxhost/certssh/internal/knownhosts"
	"github.com/vexxhost/certssh/internal/session"
)

func cmdLogin(g *globals, args []string) error {
	fs := newFlagSet(g, "login", "login [flags] [address]")
	var (
		contextName   = fs.String("context", "", "context name (default: the address's host name, or the current context)")
		persona       = fs.String("as", config.PersonaHuman, "persona: human or agent")
		backendName   = fs.String("backend", "", "backend for a new context: openbao, vault or local")
		method        = fs.String("method", "", "login method: oidc or token")
		mount         = fs.String("mount", "", "auth mount")
		role          = fs.String("role", "", "auth role (default: the mount's default_role)")
		callback      = fs.String("callback", "", "OIDC callback mode: client, direct or device")
		listen        = fs.String("listen", "", "address for the OIDC client callback (default localhost:8250)")
		token         = fs.String("token", "", "token for -method token (default BAO_TOKEN, VAULT_TOKEN or ~/.vault-token)")
		namespace     = fs.String("namespace", "", "namespace")
		caCert        = fs.String("ca-cert", "", "CA bundle to verify the server")
		userCA        = fs.String("user-ca", "", "SSH user CA mount (default ssh-client-signer)")
		hostCA        = fs.String("host-ca", "", "SSH host CA mount (default ssh-host-signer, - for none)")
		signRole      = fs.String("signing-role", "", "SSH signing role for this persona (default: the persona's name)")
		profiles      = fs.String("profiles", "", "site profile file")
		hostCAPats    = fs.String("host-ca-patterns", "", "comma-separated host patterns the host CA is trusted for (default: the profiles' hosts, or * without profiles)")
		principalsExt = fs.String("principals-extension", "", "host-cert extension listing the accepted principals (default certssh-principals@vexxhost.com)")
		noBrowser     = fs.Bool("no-browser", false, "print the login URL instead of opening a browser")
		noTrust       = fs.Bool("no-trust", false, "do not install the host CA in ~/.ssh/known_hosts")
	)
	var ttl time.Duration
	fs.Func("ttl", "request a session `duration` for this OpenBao OIDC login with -as agent (whole seconds above 10s, e.g. 3h30m; default: role TTL)", func(value string) error {
		d, err := time.ParseDuration(value)
		if err != nil {
			return err
		}
		if err := backend.ValidateLoginTTL(d); err != nil {
			return err
		}
		ttl = d
		return nil
	})
	var delegated *config.PersonalKeys
	fs.Func("delegated-keys", "delegated key mounts for -as agent: `transit_mount,index_mount` (requires -key-owner-field)", func(value string) error {
		transit, index, ok := strings.Cut(value, ",")
		if !ok || transit == "" || index == "" || strings.Contains(index, ",") {
			return errors.New("expected transit_mount,index_mount")
		}
		delegated = &config.PersonalKeys{TransitMount: transit, IndexMount: index}
		return nil
	})
	var ownerField string
	fs.Func("key-owner-field", "token metadata `field` for -delegated-keys (for example oid)", func(value string) error {
		if value == "" {
			return errors.New("expected a token metadata field name")
		}
		ownerField = value
		return nil
	})
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 1 {
		return errors.New("login takes at most one address")
	}
	if *persona != config.PersonaHuman && *persona != config.PersonaAgent {
		return fmt.Errorf("-as must be %s or %s", config.PersonaHuman, config.PersonaAgent)
	}
	if ttl != 0 && *persona != config.PersonaAgent {
		return errors.New("-ttl requires -as agent")
	}
	if delegated != nil {
		if *persona != config.PersonaAgent {
			return errors.New("-delegated-keys requires -as agent")
		}
		if ownerField == "" {
			return errors.New("-delegated-keys requires -key-owner-field")
		}
		delegated.Owner = config.KeyOwner{Source: config.OwnerTokenMetadata, Field: ownerField}
	} else if ownerField != "" {
		return errors.New("-key-owner-field requires -delegated-keys")
	}

	cfg, err := g.load()
	if err != nil {
		return err
	}
	address := ""
	if len(pos) == 1 {
		address = pos[0]
	}
	name := *contextName
	if name == "" && address != "" {
		u, err := url.Parse(address)
		if err != nil || u.Hostname() == "" {
			return fmt.Errorf("invalid address %q", address)
		}
		name = u.Hostname()
	}
	if name == "" {
		// A single saved context is current even without an explicit current field.
		name, _, _ = cfg.Resolve("")
	}
	if name == "" {
		return errors.New("give the CA's address: certssh login https://openbao.example.com")
	}
	if cfg.Contexts == nil {
		cfg.Contexts = map[string]*config.Context{}
	}
	ctx := cfg.Contexts[name]
	if ctx == nil {
		if address == "" && *backendName != "local" {
			return fmt.Errorf("context %q does not exist; give its address", name)
		}
		ctx = &config.Context{}
		cfg.Contexts[name] = ctx
	}
	if address != "" {
		ctx.Address = address
	}
	set := func(dst *string, v string) {
		if v != "" {
			*dst = v
		}
	}
	set(&ctx.Backend, *backendName)
	set(&ctx.Namespace, *namespace)
	set(&ctx.CACert, *caCert)
	set(&ctx.CA.User, *userCA)
	set(&ctx.CA.Host, *hostCA)
	set(&ctx.PrincipalsExtension, *principalsExt)
	if delegated != nil {
		ctx.DelegatedKeys = delegated
	}
	if *profiles != "" {
		ctx.Profiles = config.Profiles{Source: "file", Path: *profiles}
	}
	if *hostCAPats != "" {
		ctx.HostCAPatterns = strings.Split(*hostCAPats, ",")
	}
	if *signRole != "" {
		if ctx.Roles == nil {
			ctx.Roles = map[string]string{}
		}
		ctx.Roles[*persona] = *signRole
	}
	l := ctx.Login[*persona]
	set(&l.Method, *method)
	set(&l.Mount, *mount)
	set(&l.Role, *role)
	set(&l.Callback, *callback)
	set(&l.ListenAddress, *listen)
	if l != (config.Login{}) {
		if ctx.Login == nil {
			ctx.Login = map[string]config.Login{}
		}
		ctx.Login[*persona] = l
	}
	if current, _, _ := cfg.Resolve(""); current != name {
		cfg.Current = name
	}
	oidc := ctx.LoginFor(*persona).Method == "oidc"
	if ttl != 0 && (ctx.BackendName() != "openbao" || !oidc || *token != "") {
		return errors.New("-ttl requires OpenBao OIDC login without -token")
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := cfg.CheckManaged(); err != nil {
		return err
	}

	b, err := backends.Open(name, ctx)
	if err != nil {
		return err
	}
	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *persona == config.PersonaAgent && ctx.DelegatedKeys != nil {
		fmt.Fprintf(g.errOut, "Delegated access: the agent and anyone with its token can sign arbitrary data with all your keys in %s, including hidden keys and keys added later, until the token expires.\n\n", ctx.DelegatedKeys.TransitMount)
	}
	if *persona == config.PersonaAgent && oidc && ctx.BackendName() == "openbao" {
		if ttl != 0 {
			fmt.Fprintf(g.errOut, "Requested session TTL: %s.\n", ttl)
		}
		fmt.Fprintln(g.errOut, "Anyone with a renewable token and permission to renew it can extend the lease up to OpenBao's maximum, even beyond the initial session TTL.")
	}
	sess, err := b.Login(sigCtx, *persona, backend.LoginOptions{
		Token: *token, TTL: ttl, Out: g.errOut, OpenURL: browser.Open, NoBrowser: *noBrowser,
	})
	if err != nil {
		return fmt.Errorf("login failed: %w", err)
	}
	sess.Context = name
	// Only remember the context once a login has worked.
	err = cfg.Save()
	if err == nil {
		err = g.store().Save(sess)
	}
	if err != nil {
		// Revoke only freshly issued OIDC tokens, never a caller's own token.
		if *persona == config.PersonaAgent && oidc && ctx.BackendName() != "local" {
			cleanup, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if b.Logout(cleanup, sess) != nil {
				return fmt.Errorf("%w; failed to revoke the new OIDC token", err)
			}
		}
		return err
	}
	if left := time.Until(sess.ExpiresAt); ttl != 0 && left < ttl-2*time.Second {
		fmt.Fprintf(g.errOut, "warning: OpenBao granted a shorter lease than requested (%s remaining, requested %s)\n", left.Round(time.Second), ttl)
	}
	fmt.Fprintf(g.out, "Logged in to %s as %s (%s%s)\n", name, sess.DisplayName, sess.Persona, expiry(sess))

	if !*noTrust {
		if err := trust(sigCtx, g, name, ctx, b); err != nil {
			fmt.Fprintf(g.errOut, "warning: trusting the host CA failed: %v\n", err)
		}
	}
	reportAgent(g, cfg)
	return nil
}

func loginHint(c *config.Context, s *backend.Session) string {
	if c.DelegatedKeys != nil && ((s == nil && c.PersonalKeys == nil) || (s != nil && s.Persona == config.PersonaAgent)) {
		return "certssh login -as agent -no-browser"
	}
	return "certssh login"
}

func expiry(s *backend.Session) string {
	if s.ExpiresAt.IsZero() {
		return ", no expiry"
	}
	if s.Persona == config.PersonaAgent {
		return ", expires " + agentExpiry(s.ExpiresAt, time.Now())
	}
	return ", expires " + s.ExpiresAt.Local().Format("Jan 2 15:04")
}

func agentExpiry(expires, now time.Time) string {
	return fmt.Sprintf("%s, %s remaining", expires.Local().Format("Jan 2 15:04:05 MST"), expires.Sub(now).Round(time.Second))
}

// trust writes the host CA's @cert-authority line for a context.
func trust(ctx context.Context, g *globals, name string, c *config.Context, b backend.Backend) error {
	file := config.KnownHostsFile()
	keys, changed, err := hostca.Install(ctx, name, c, b, file, config.SystemKnownHostsFile())
	if err != nil || !changed {
		return err
	}
	fps := make([]string, len(keys))
	for i, k := range keys {
		fps[i] = ssh.FingerprintSHA256(k)
	}
	fmt.Fprintf(g.out, "Trusting host CA %s in %s\n", strings.Join(fps, ", "), tilde(file))
	return nil
}

// reportAgent tells the agent to pick up changes and checks that ssh will
// talk to it.
func reportAgent(g *globals, cfg *config.Config) {
	socket := cfg.SocketPath()
	if err := agent.RequestReload(socket); err != nil {
		fmt.Fprintf(g.errOut, "\nThe certssh agent is not running. Start it with:\n\n    certssh agent install\n\nor, with home-manager, programs.certssh.enable (see the README).\n\n")
		return
	}
	if hint := agentHint(socket, cfg.Path()); hint != "" {
		fmt.Fprintf(g.errOut, "\n%s\n", hint)
	}
}

func cmdLogout(g *globals, args []string) error {
	fs := newFlagSet(g, "logout", "logout [-context name]")
	contextName := fs.String("context", "", "context (default: current)")
	if _, err := parseInterspersed(fs, args); err != nil {
		return err
	}
	cfg, err := g.load()
	if err != nil {
		return err
	}
	name, ctx, err := cfg.Resolve(*contextName)
	if err != nil {
		return err
	}
	store := g.store()
	sess, err := store.Load(name)
	if errors.Is(err, session.ErrNoSession) {
		fmt.Fprintf(g.out, "Not logged in to %s\n", name)
		return nil
	}
	if err != nil {
		return err
	}
	if b, err := backends.Open(name, ctx); err == nil {
		lctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		if err := b.Logout(lctx, sess); err != nil {
			if sess.Persona == config.PersonaAgent {
				fmt.Fprintln(g.errOut, "warning: could not confirm revocation of the agent token; it may still be valid")
			} else {
				fmt.Fprintf(g.errOut, "warning: revoking the token failed: %v\n", err)
			}
		}
		cancel()
	}
	if err := store.Delete(name); err != nil {
		return err
	}
	_ = agent.RequestReload(cfg.SocketPath())
	fmt.Fprintf(g.out, "Logged out of %s\n", name)
	return nil
}

func cmdTrust(g *globals, args []string) error {
	fs := newFlagSet(g, "trust", "trust [-context name] [-remove]")
	contextName := fs.String("context", "", "context (default: current)")
	remove := fs.Bool("remove", false, "remove the context's host CA lines instead")
	if _, err := parseInterspersed(fs, args); err != nil {
		return err
	}
	cfg, err := g.load()
	if err != nil {
		return err
	}
	name, ctx, err := cfg.Resolve(*contextName)
	if err != nil {
		return err
	}
	if *remove {
		changed, err := knownhosts.Remove(config.KnownHostsFile(), name)
		if err == nil && changed {
			fmt.Fprintf(g.out, "Removed the host CA for %s from %s\n", name, tilde(config.KnownHostsFile()))
		}
		return err
	}
	b, err := backends.Open(name, ctx)
	if err != nil {
		return err
	}
	if err := trust(context.Background(), g, name, ctx, b); err != nil {
		return err
	}
	_ = agent.RequestReload(cfg.SocketPath())
	return nil
}
