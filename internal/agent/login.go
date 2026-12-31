package agent

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/vexxhost/certssh/internal/backend"
	"github.com/vexxhost/certssh/internal/config"
	"github.com/vexxhost/certssh/internal/hostca"
	"github.com/vexxhost/certssh/internal/session"
)

const (
	// loginWait is how long a connection waits for a login the agent
	// started; sshd drops clients that take longer than its LoginGraceTime
	// (120 seconds by default) to authenticate.
	loginWait = 100 * time.Second
	// loginTimeout bounds the login itself, which keeps going after the
	// connection that started it gave up, so the next one succeeds.
	loginTimeout = 5 * time.Minute
	// loginCooldown keeps a failed or abandoned login from reopening the
	// browser on every connection.
	loginCooldown = 2 * time.Minute
	// refreshEvery limits silent logins after a refusal, which pick up
	// groups activated since the last login (Entra PIM, for example).
	refreshEvery = 5 * time.Minute
)

type loginAttempt struct {
	done chan struct{}
	err  error
}

// certificateFor returns the certificate for a recognised host, logging in
// first when there is no usable session and agent.login_on_demand is set.
func (a *Agent) certificateFor(res resolution, host string) (*certEntry, error) {
	get := func() (*certEntry, error) {
		if len(res.hinted) > 0 {
			return a.ensureFirst(res.cs, res.hinted, host)
		}
		return a.ensure(res.cs, res.principals, host)
	}
	e, err := get()
	switch {
	case (errors.Is(err, session.ErrNoSession) || errors.Is(err, backend.ErrSessionExpired)) && a.loginOnDemand(res.cs, host):
		e, err = get()
	case errors.Is(err, backend.ErrDenied) && !errors.Is(err, backend.ErrKeyRefused) && a.refreshGroups(res.cs, host):
		e, err = get()
	}
	return e, err
}

// refreshGroups logs in again, silently, when the CA refused a principal and
// the context signs in through Windows. Policies follow groups in the
// sign-in token, so a group activated since the last login (through Entra
// PIM, say) takes effect on the next connection with nothing for the user
// to do. It reports whether there is a new session.
func (a *Agent) refreshGroups(cs *contextState, host string) bool {
	if cs.cfg.LoginFor(config.PersonaHuman).Method != "wam" {
		return false
	}
	now := a.now()
	cs.mu.Lock()
	if cs.session == nil || !cs.canLoginAsHuman(cs.session) ||
		now.Sub(cs.session.IssuedAt) < time.Minute || now.Sub(cs.groupsRefreshed) < refreshEvery {
		cs.mu.Unlock()
		return false
	}
	cs.groupsRefreshed = now
	cs.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := a.newSession(ctx, cs, backend.LoginOptions{Silent: true}); err != nil {
		a.log.Debug("logging in again for new groups failed", "context", cs.name, "error", err)
		return false
	}
	a.log.Info("logged in again to pick up new group memberships", "context", cs.name, "host", host)
	return true
}

// A missing session in a context with delegation requires an explicit choice
// of persona. Never turn a logged-out agent into a human login.
func (cs *contextState) canLoginAsHuman(sess *backend.Session) bool {
	if sess == nil {
		return cs.cfg.DelegatedKeys == nil
	}
	return sess.Persona == config.PersonaHuman || (sess.Persona == "" && cs.cfg.DelegatedKeys == nil)
}

// loginOnDemand logs in to the context through the browser, one login at a
// time, and reports whether a new session is ready.
func (a *Agent) loginOnDemand(cs *contextState, host string) bool {
	cfg, _, _ := a.snapshot()
	if !cfg.Agent.OnDemand() || a.opts.OpenURL == nil {
		return false
	}
	cs.mu.Lock()
	// Unattended agents log in with -as agent, which needs a person to
	// approve it; only people's sessions are renewed this way.
	if !cs.canLoginAsHuman(cs.session) {
		cs.mu.Unlock()
		return false
	}
	l := cs.login
	if l == nil {
		if !cs.loginFailed.IsZero() && a.now().Sub(cs.loginFailed) < loginCooldown {
			cs.mu.Unlock()
			return false
		}
		l = &loginAttempt{done: make(chan struct{})}
		cs.login = l
		go a.runLogin(cs, l, host)
	}
	cs.mu.Unlock()
	select {
	case <-l.done:
		return l.err == nil
	case <-time.After(loginWait):
		return false
	}
}

func (a *Agent) runLogin(cs *contextState, l *loginAttempt, host string) {
	ctx, cancel := context.WithTimeout(context.Background(), loginTimeout)
	defer cancel()
	a.log.Info("no usable session; opening the browser to log in", "context", cs.name, "host", host)
	sess, err := a.newSession(ctx, cs, backend.LoginOptions{
		Out:     logWriter{a: a, context: cs.name},
		OpenURL: a.opts.OpenURL,
	})
	if err == nil {
		if _, _, terr := hostca.Install(ctx, cs.name, cs.cfg, cs.backend, a.knownHosts, a.systemKnownHosts()); terr != nil {
			a.log.Warn("trusting the host CA failed", "context", cs.name, "error", terr)
		}
	}
	cs.mu.Lock()
	l.err = err
	cs.login = nil
	if err != nil {
		cs.loginFailed = a.now()
	} else {
		cs.loginFailed = time.Time{}
		cs.hostCAs = nil // reread, with the CA just trusted
	}
	cs.mu.Unlock()
	close(l.done)
	if err != nil {
		a.log.Warn("login failed", "context", cs.name, "error", err, "retry_after", loginCooldown)
		return
	}
	a.log.Info("logged in", "context", cs.name, "as", sess.DisplayName, "expires", sess.ExpiresAt.Format(time.RFC3339))
}

// newSession logs in to the context as a person and saves the session where
// the CLI and later connections find it.
func (a *Agent) newSession(ctx context.Context, cs *contextState, opts backend.LoginOptions) (*backend.Session, error) {
	sess, err := cs.backend.Login(ctx, config.PersonaHuman, opts)
	if err != nil {
		return nil, err
	}
	sess.Context = cs.name
	// A person may have approved a delegated login while the browser or
	// Windows was open. Don't overwrite it with our implicit human session.
	cs.mu.Lock()
	defer cs.mu.Unlock()
	current, err := cs.store.Load(cs.name)
	if err != nil && !errors.Is(err, session.ErrNoSession) {
		return nil, err
	}
	if !cs.canLoginAsHuman(current) {
		return nil, errors.New("session changed during login")
	}
	return sess, cs.store.Save(sess)
}

// logWriter passes what a login tells the user (such as the URL to open if
// the browser did not start) to the agent's log.
type logWriter struct {
	a       *Agent
	context string
}

func (w logWriter) Write(p []byte) (int, error) {
	if msg := strings.TrimSpace(string(p)); msg != "" {
		w.a.log.Info(msg, "context", w.context)
	}
	return len(p), nil
}
