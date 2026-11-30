//go:build windows

package launcher

import (
	"fmt"
	"log/slog"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

// ServiceName is the Windows service name the MSI registers.
const ServiceName = "certssh"

// Session change events (WTS_* in winuser.h).
const (
	wtsConsoleConnect = 0x1
	wtsRemoteConnect  = 0x3
	wtsSessionLogon   = 0x5
	wtsSessionLogoff  = 0x6
	wtsSessionUnlock  = 0x8
)

const (
	// retryEvery is how often agents waiting out a backoff, or sessions the
	// launcher could not start one in, are tried again.
	retryEvery = 5 * time.Second
	maxBackoff = time.Minute
	// An agent that ran this long before exiting gets restarted at once.
	healthyRun = time.Minute
)

// Launcher starts and supervises one agent per signed-in user session.
type Launcher struct {
	// Exe and Args are the agent to start, normally
	// <install dir>\certsshw.exe agent -managed-service.
	Exe  string
	Args []string
	Log  *slog.Logger

	agents map[uint32]*agentProc
	exits  chan exit
	done   chan struct{}
	now    func() time.Time
}

// exit reports that an agent process ended. The goroutine waiting on the
// process owns its handle and closes it after reading the exit code.
type exit struct {
	session uint32
	pid     uint32
	code    uint32
}

type agentProc struct {
	pid      uint32 // 0 while not running
	started  time.Time
	failures int
	retryAt  time.Time
}

// Run hands the launcher to the service control manager and returns when
// the service stops.
func Run(l *Launcher) error {
	return svc.Run(ServiceName, l)
}

// IsService reports whether the process was started by the service control
// manager.
func IsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

// Execute implements svc.Handler.
func (l *Launcher) Execute(_ []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	s <- svc.Status{State: svc.StartPending}
	l.agents = map[uint32]*agentProc{}
	l.exits = make(chan exit)
	l.done = make(chan struct{})
	defer close(l.done)
	if l.now == nil {
		l.now = time.Now
	}
	l.Log.Info("launcher started", "agent", l.Exe)
	l.reconcile()
	s <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown | svc.AcceptSessionChange}
	tick := time.NewTicker(retryEvery)
	defer tick.Stop()
	for {
		select {
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				s <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				s <- svc.Status{State: svc.StopPending}
				l.stopAll()
				l.Log.Info("launcher stopped")
				return false, 0
			case svc.SessionChange:
				l.sessionChanged(c.EventType, c.EventData)
			}
		case e := <-l.exits:
			l.exited(e)
			l.reconcile()
		case <-tick.C:
			l.reconcile()
		}
	}
}

func (l *Launcher) sessionChanged(event uint32, data uintptr) {
	if data == 0 {
		return
	}
	// The service control manager passes a pointer to the notification.
	n := (*windows.WTSSESSION_NOTIFICATION)(*(*unsafe.Pointer)(unsafe.Pointer(&data))) //nolint:gosec // see above
	switch event {
	case wtsSessionLogoff:
		// The agent ends with the session; forget it so the next logon
		// starts fresh.
		delete(l.agents, n.SessionID)
	case wtsSessionLogon, wtsSessionUnlock, wtsConsoleConnect, wtsRemoteConnect:
		if a := l.agents[n.SessionID]; a != nil {
			a.retryAt = time.Time{} // the user is back: try now
		}
		l.reconcile()
	}
}

// exited records that an agent ended and when to start it again.
func (l *Launcher) exited(e exit) {
	a := l.agents[e.session]
	if a == nil || a.pid != e.pid {
		return // the session ended, or a newer agent already runs
	}
	now := l.now()
	a.pid = 0
	if now.Sub(a.started) >= healthyRun {
		a.failures = 0
	}
	a.failures++
	a.retryAt = now.Add(backoff(a.failures))
	l.Log.Warn("agent exited", "session", e.session, "pid", e.pid, "exit_code", e.code, "restart_in", a.retryAt.Sub(now))
}

// watch waits for an agent process to end and reports it.
func (l *Launcher) watch(session, pid uint32, h windows.Handle) {
	_, _ = windows.WaitForSingleObject(h, windows.INFINITE)
	var code uint32
	_ = windows.GetExitCodeProcess(h, &code)
	_ = windows.CloseHandle(h)
	select {
	case l.exits <- exit{session: session, pid: pid, code: code}:
	case <-l.done:
	}
}

// reconcile starts an agent in every user session that has none, backing
// off when an agent keeps failing.
func (l *Launcher) reconcile() {
	now := l.now()
	sessions, err := userSessions()
	if err != nil {
		l.Log.Error("listing sessions failed", "error", err)
		return
	}
	for _, session := range sessions {
		a := l.agents[session]
		if a == nil {
			a = &agentProc{}
			l.agents[session] = a
		}
		if a.pid != 0 || now.Before(a.retryAt) {
			continue
		}
		h, pid, err := l.spawn(session)
		if err != nil {
			a.failures++
			a.retryAt = now.Add(backoff(a.failures))
			l.Log.Debug("starting agent failed", "session", session, "error", err)
			continue
		}
		a.pid, a.started = pid, now
		go l.watch(session, pid, h)
		l.Log.Info("agent started", "session", session, "pid", pid)
	}
}

// backoff doubles from one second to a minute.
func backoff(failures int) time.Duration {
	if failures <= 0 {
		return 0
	}
	d := time.Second << min(failures-1, 6)
	return min(d, maxBackoff)
}

// stopAll ends every agent. While its watcher holds the process handle, an
// agent's PID cannot be reused by another process.
func (l *Launcher) stopAll() {
	for session, a := range l.agents {
		if a.pid != 0 {
			if h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, a.pid); err == nil {
				_ = windows.TerminateProcess(h, 0)
				_ = windows.CloseHandle(h)
			}
		}
		delete(l.agents, session)
	}
}

// userSessions lists sessions with a signed-in user (active or
// disconnected), excluding session 0 where services run.
func userSessions() ([]uint32, error) {
	var info *windows.WTS_SESSION_INFO
	var n uint32
	if err := windows.WTSEnumerateSessions(0, 0, 1, &info, &n); err != nil {
		return nil, err
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(info))) //nolint:gosec // Win32 API
	var out []uint32
	for _, s := range unsafe.Slice(info, n) { //nolint:gosec // array returned by WTSEnumerateSessions
		if s.SessionID != 0 && (s.State == windows.WTSActive || s.State == windows.WTSDisconnected) {
			out = append(out, s.SessionID)
		}
	}
	return out, nil
}

// spawn starts the agent as the session's user on that session's
// interactive desktop, with the user's own environment and profile
// directory, the way Explorer would.
func (l *Launcher) spawn(session uint32) (windows.Handle, uint32, error) {
	var token windows.Token
	if err := windows.WTSQueryUserToken(session, &token); err != nil {
		return 0, 0, fmt.Errorf("no user token for session %d: %w", session, err)
	}
	defer token.Close()
	var env *uint16
	if err := windows.CreateEnvironmentBlock(&env, token, false); err != nil {
		return 0, 0, fmt.Errorf("building the user's environment: %w", err)
	}
	defer windows.DestroyEnvironmentBlock(env) //nolint:errcheck
	profile, err := token.GetUserProfileDirectory()
	if err != nil {
		return 0, 0, fmt.Errorf("finding the user's profile: %w", err)
	}
	exe, err := windows.UTF16PtrFromString(l.Exe)
	if err != nil {
		return 0, 0, err
	}
	cmdline, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(append([]string{l.Exe}, l.Args...)))
	if err != nil {
		return 0, 0, err
	}
	dir, err := windows.UTF16PtrFromString(profile)
	if err != nil {
		return 0, 0, err
	}
	desktop, err := windows.UTF16PtrFromString(`winsta0\default`)
	if err != nil {
		return 0, 0, err
	}
	si := windows.StartupInfo{Desktop: desktop}
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi windows.ProcessInformation
	if err := windows.CreateProcessAsUser(token, exe, cmdline, nil, nil, false,
		windows.CREATE_UNICODE_ENVIRONMENT|windows.CREATE_NEW_PROCESS_GROUP, env, dir, &si, &pi); err != nil {
		return 0, 0, fmt.Errorf("starting %s: %w", l.Exe, err)
	}
	_ = windows.CloseHandle(pi.Thread)
	return pi.Process, pi.ProcessId, nil
}
