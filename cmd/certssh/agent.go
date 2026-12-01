package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/vexxhost/certssh/internal/agent"
	"github.com/vexxhost/certssh/internal/browser"
	"github.com/vexxhost/certssh/internal/config"
	"github.com/vexxhost/certssh/internal/service"
	"github.com/vexxhost/certssh/internal/tpmkey"
	"gopkg.in/natefinch/lumberjack.v2"
)

const managedServiceArg = "-managed-service"

func cmdAgent(g *globals, args []string) error {
	// The installed service puts this internal marker first. Consume it before
	// registering user-facing flags so it remains in the process command line
	// for package upgrades without appearing in help.
	managed := false
	if len(args) > 0 && args[0] == managedServiceArg {
		args = args[1:]
		managed = true
	}
	fs := newFlagSet(g, "agent", "agent [-socket path] [-upstream path|none] [-log-file path]")
	socket := fs.String("socket", "", "socket to listen on (default: agent.socket in the config, or "+config.DefaultSocket()+")")
	upstream := fs.String("upstream", "", "upstream agent socket, or none (default: agent.upstream, or SSH_AUTH_SOCK)")
	level := fs.String("log-level", "info", "log level: debug, info, warn or error")
	format := fs.String("log-format", "text", "log format: text or json")
	logPath := fs.String("log-file", "", "write the log to this file, keeping one older copy past 10 MB (default: stderr)")
	if _, err := parseInterspersed(fs, args); err != nil {
		return err
	}
	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(*level)); err != nil {
		return fmt.Errorf("-log-level: %w", err)
	}
	// On Windows the managed agent runs as certsshw.exe, which has no
	// console to write to.
	if *logPath == "" && managed && runtime.GOOS == "windows" {
		*logPath = filepath.Join(config.StateDir(), "agent.log")
	}
	out := g.errOut
	if *logPath != "" {
		if err := os.MkdirAll(filepath.Dir(*logPath), 0o700); err != nil {
			return fmt.Errorf("-log-file: %w", err)
		}
		logs := &lumberjack.Logger{Filename: *logPath, MaxSize: 10, MaxBackups: 1}
		defer logs.Close()
		out = logs
	}
	opts := &slog.HandlerOptions{Level: lvl}
	var logger *slog.Logger
	switch *format {
	case "text":
		logger = slog.New(slog.NewTextHandler(out, opts))
	case "json":
		logger = slog.New(slog.NewJSONHandler(out, opts))
	default:
		return errors.New("-log-format must be text or json")
	}

	cfg, err := g.load()
	if err != nil {
		return err
	}
	path := *socket
	if path == "" {
		path = cfg.SocketPath()
	}
	a, err := agent.New(agent.Options{
		ConfigPath: cfg.Path(),
		Socket:     path,
		Upstream:   *upstream,
		Sessions:   g.store(),
		Logger:     logger,
		OpenURL:    browser.Open,
	})
	if err != nil {
		return err
	}
	l, err := agent.Listen(path)
	if err != nil {
		return err
	}
	defer agent.RemoveSocket(path)
	// On Windows, programs find this user's agent through a per-user
	// SSH_AUTH_SOCK, which only a process running as the user can set.
	if managed && runtime.GOOS == "windows" {
		if err := service.SetUserEnv("SSH_AUTH_SOCK", path); err != nil {
			logger.Warn("setting SSH_AUTH_SOCK for the user failed", "error", err)
		}
	}
	defer a.Close()
	// Holding the socket means no other agent runs for this user, so TPM
	// keys from an agent that was killed can go.
	if tpmkey.Supported() {
		if n, err := tpmkey.DeleteStale(); err != nil {
			logger.Debug("cleaning up TPM keys failed", "error", err)
		} else if n > 0 {
			logger.Info("deleted TPM keys left by an earlier agent", "count", n)
		}
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		a.TrustManagedHostCAs(ctx)
	}()
	st := a.Status()
	logger.Info("agent listening", "socket", path, "version", version, "contexts", len(st.Contexts), "upstream", st.Upstream)

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		for s := range sigs {
			if s == syscall.SIGHUP {
				if err := a.Reload(); err != nil {
					logger.Error("reload failed", "error", err)
				} else {
					logger.Info("configuration reloaded")
				}
				continue
			}
			logger.Info("shutting down", "signal", s.String())
			_ = l.Close()
			return
		}
	}()
	return a.Serve(l)
}

func cmdAgentInstall(g *globals, args []string) error {
	fs := newFlagSet(g, "agent install", "agent install [-print]")
	printOnly := fs.Bool("print", false, "print the service definition instead of installing it")
	if _, err := parseInterspersed(fs, args); err != nil {
		return err
	}
	cfg, err := g.load()
	if err != nil {
		return err
	}
	socket := cfg.SocketPath()
	exe, err := service.Executable()
	if err != nil {
		return err
	}
	argv := []string{exe}
	if g.configPath != "" {
		argv = append(argv, "-config", g.configPath)
	}
	// Package upgrades use this marker to restart only service-managed agents,
	// without terminating a manually started foreground agent.
	argv = append(argv, "agent", managedServiceArg)
	svc, err := service.For(argv, socket, config.StateDir())
	if err != nil {
		return err
	}
	if *printOnly {
		fmt.Fprintf(g.out, "# %s\n%s", svc.Path, svc.Content)
		return nil
	}

	// Remember the agent ssh uses today so its keys stay available through
	// ours. An IdentityAgent setting (1Password, Secretive) has a stable path
	// on every system; SSH_AUTH_SOCK only on Linux.
	if cfg.Agent.Upstream == "" {
		cur, fromConfig := sshAgent()
		if cur != "" && !sameSocket(cur, socket) && (fromConfig || svc.RecordUpstream(cur)) {
			cfg.Agent.Upstream = cur
			if err := cfg.Save(); err != nil {
				return err
			}
			fmt.Fprintf(g.out, "Keys from %s stay available through certssh (agent.upstream)\n", tilde(cur))
		}
	}
	if err := svc.Install(); err != nil {
		return err
	}
	fmt.Fprintf(g.out, "Installed %s\n", tilde(svc.Path))
	if hint := agentHint(socket, cfg.Path()); hint != "" {
		fmt.Fprintf(g.out, "\n%s", hint)
		if env := svc.EnvHint(); env != "" {
			fmt.Fprintln(g.out, strings.TrimRight("\n"+env, "\n"))
		}
	}
	return nil
}

func cmdAgentUninstall(g *globals, args []string) error {
	fs := newFlagSet(g, "agent uninstall", "agent uninstall")
	if _, err := parseInterspersed(fs, args); err != nil {
		return err
	}
	cfg, err := g.load()
	if err != nil {
		return err
	}
	svc, err := service.For(nil, cfg.SocketPath(), config.StateDir())
	if err != nil {
		return err
	}
	if err := svc.Uninstall(); err != nil {
		return err
	}
	fmt.Fprintf(g.out, "Removed %s\n", tilde(svc.Path))
	return nil
}
