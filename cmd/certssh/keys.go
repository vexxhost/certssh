package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"

	"github.com/vexxhost/certssh/internal/agent"
	"github.com/vexxhost/certssh/internal/backend"
	"github.com/vexxhost/certssh/internal/backends"
	"github.com/vexxhost/certssh/internal/config"
	"github.com/vexxhost/certssh/internal/session"
)

const keysUsage = `Usage: certssh keys <command> (current context)

  list                         Refresh and list names, types and fingerprints
  public <name>                Print an enrolled SSH public key
  owner                        Print the effective key owner UUID

Human login only:
  generate <name> [-type type] Generate a non-exportable Transit key (default ecdsa-p384)
  import <name> <path|->       Import a private key from a trusted file or stdin
  remove <name>                Hide a key from the index; this is NOT revocation
  add <name>                   Re-enroll an existing Transit key you own

Types: ecdsa-p384, ed25519, rsa-2048, rsa-3072, rsa-4096.
Encrypted imports prompt for the passphrase on a terminal.
`

func cmdKeys(g *globals, args []string) error {
	fs := flag.NewFlagSet("keys", flag.ContinueOnError)
	fs.SetOutput(g.errOut)
	fs.Usage = func() { fmt.Fprint(g.errOut, keysUsage) }
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fs.Usage()
		return flag.ErrHelp
	}
	// Don't let flag errors echo an accidentally pasted private key.
	for _, arg := range args {
		if strings.Contains(arg, "-----BEGIN") || strings.ContainsAny(arg, "\r\n") {
			return errors.New("provide a key file path or - for stdin, never private key text")
		}
	}
	action, want := args[0], 1
	var keyType string
	switch action {
	case "help":
		fs.Usage()
		return nil
	case "list", "owner":
		want = 0
	case "import":
		want = 2
	case "generate":
		fs.StringVar(&keyType, "type", backend.PersonalKeyTypes[0], "Transit key type")
	case "public", "add", "remove":
	default:
		return errors.New("unknown keys command (see certssh keys -h)")
	}
	pos, err := parseInterspersed(fs, args[1:])
	if err != nil {
		return err
	}
	if action == "generate" {
		if err := backend.CheckPersonalKeyType(keyType); err != nil {
			return fmt.Errorf("-type: %w", err)
		}
	}
	if len(pos) != want {
		fs.Usage()
		return fmt.Errorf("wrong number of arguments for keys %s", action)
	}
	if len(pos) > 0 && !backend.ValidKeyName(pos[0]) {
		return errors.New("key names must be 1-64 lowercase letters or digits with optional internal hyphens or underscores")
	}

	cfg, err := g.load()
	if err != nil {
		return err
	}
	name, c, err := cfg.Resolve("")
	if err != nil {
		return err
	}
	s, err := g.store().Load(name)
	if err != nil && !errors.Is(err, session.ErrNoSession) {
		return err
	}
	readOnly := action == "list" || action == "public" || action == "owner"
	login := "certssh login"
	if readOnly {
		login = loginHint(c, s)
	}
	if s == nil || s.Context != name || s.Token == "" || s.Expired(time.Now()) {
		return fmt.Errorf("personal keys require a current session for %q; run %s", name, login)
	}
	if !readOnly && s.Persona != config.PersonaHuman {
		return fmt.Errorf("keys %s requires a human session for %q; run certssh login", action, name)
	}
	if c.KeysFor(s.Persona) == nil {
		switch s.Persona {
		case config.PersonaAgent:
			return fmt.Errorf("delegated_keys is not configured for context %q", name)
		case config.PersonaHuman:
			return fmt.Errorf("personal_keys is not configured for context %q", name)
		default:
			return fmt.Errorf("unknown session persona for context %q", name)
		}
	}
	b, err := backends.Open(name, c)
	if err != nil {
		return err
	}
	keys, ok := b.(backend.PersonalKeys)
	if !ok {
		return fmt.Errorf("backend %q does not support personal keys", c.BackendName())
	}
	err = runKeys(g, keys, s, action, keyType, pos)
	if errors.Is(err, backend.ErrSessionExpired) {
		return fmt.Errorf("%w; run %s", err, login)
	}
	if err == nil && action != "public" && action != "owner" {
		_ = agent.RequestReload(cfg.SocketPath())
	}
	return err
}

func runKeys(g *globals, b backend.PersonalKeys, s *backend.Session, action, keyType string, pos []string) error {
	ctx := context.Background()
	var key backend.PersonalKey
	var err error
	switch action {
	case "owner":
		owner, err := b.PersonalOwner(ctx, s)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(g.out, "owner: %s\n", owner)
		return err
	case "list", "public":
		keys, warnings, err := b.PersonalKeys(ctx, s)
		if err != nil {
			return err
		}
		for _, w := range warnings {
			fmt.Fprintln(g.errOut, "warning:", w)
		}
		for _, k := range keys {
			if action == "list" {
				printKey(g.out, k)
			} else if k.Name == pos[0] {
				_, err = g.out.Write(ssh.MarshalAuthorizedKey(k.PublicKey))
				return err
			}
		}
		if action == "public" {
			return fmt.Errorf("personal key %q is not enrolled", pos[0])
		}
		return nil
	case "remove":
		if err := b.RemovePersonal(ctx, s, pos[0]); err != nil {
			return err
		}
		fmt.Fprintf(g.out, "Removed %s from your index only. This is NOT revocation; the Transit key and remote authorizations still exist.\n", pos[0])
		return nil
	case "add":
		key, err = b.AddPersonal(ctx, s, pos[0])
	case "generate":
		key, err = b.GeneratePersonal(ctx, s, pos[0], keyType)
	case "import":
		private, readErr := readPrivateKey(pos[1], g.errOut)
		if readErr != nil {
			return readErr
		}
		key, err = b.ImportPersonal(ctx, s, pos[0], private)
	}
	if err != nil {
		return err
	}
	printKey(g.out, key)
	return nil
}

func printKey(w io.Writer, k backend.PersonalKey) {
	fmt.Fprintf(w, "%s\t%s\t%s\n", k.Name, k.PublicKey.Type(), ssh.FingerprintSHA256(k.PublicKey))
}

func readPrivateKey(path string, prompt io.Writer) (any, error) {
	f := os.Stdin
	if path != "-" {
		var err error
		f, err = os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
	}
	return parsePrivateKey(f, func() ([]byte, error) {
		// stdin may itself carry the private key. Never read a passphrase
		// from the pipe or fall back to echoed input.
		device := "/dev/tty"
		if runtime.GOOS == "windows" {
			device = "CONIN$"
		}
		tty, err := os.Open(device)
		if err != nil {
			return nil, errors.New("encrypted private key requires a terminal for the passphrase")
		}
		defer tty.Close()
		fmt.Fprint(prompt, "Private key passphrase: ")
		password, err := term.ReadPassword(int(tty.Fd()))
		fmt.Fprintln(prompt)
		return password, err
	})
}

func parsePrivateKey(r io.Reader, prompt func() ([]byte, error)) (any, error) {
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	defer clear(data)
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, errors.New("private key exceeds 1 MiB")
	}
	key, err := ssh.ParseRawPrivateKey(data)
	var encrypted *ssh.PassphraseMissingError
	if errors.As(err, &encrypted) {
		passphrase, err := prompt()
		defer clear(passphrase)
		if err != nil {
			return nil, err
		}
		return ssh.ParseRawPrivateKeyWithPassphrase(data, passphrase)
	}
	return key, err
}
