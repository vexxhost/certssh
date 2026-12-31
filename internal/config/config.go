// Package config loads and saves certssh's configuration file and resolves
// the paths it uses.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/vexxhost/certssh/internal/keytype"
	"github.com/vexxhost/certssh/internal/profile"
)

// Personas a session can be opened as.
const (
	PersonaHuman = "human"
	PersonaAgent = "agent"
)

// Config is the whole configuration file.
type Config struct {
	Current  string              `yaml:"current,omitempty"`
	Contexts map[string]*Context `yaml:"contexts,omitempty"`
	Agent    Agent               `yaml:"agent,omitempty"`

	path string
	// saved is the user's file as last read or written, so Save can skip
	// writing a file that would not change.
	saved []byte

	// The administrator's system file, layered under the user's: its
	// contexts are managed (users cannot change them) and every agent
	// setting it makes is enforced.
	systemPath    string
	managed       map[string]string // context name -> its YAML as loaded
	systemCurrent string
	systemAgent   []int // indexes of the Agent fields the system file sets
	userCurrent   string
	userAgent     Agent
}

// Context is one certificate authority and how to log in to it.
type Context struct {
	Backend    string            `yaml:"backend,omitempty"`
	Address    string            `yaml:"address,omitempty"`
	Namespace  string            `yaml:"namespace,omitempty"`
	CACert     string            `yaml:"ca_cert,omitempty"`
	Login      map[string]Login  `yaml:"login,omitempty"`
	CA         CA                `yaml:"ca,omitempty"`
	Roles      map[string]string `yaml:"roles,omitempty"`
	Principals string            `yaml:"principals,omitempty"`
	// PrincipalPatterns limits, per persona, which principals listed in a
	// host certificate are requested (for example agent: ["agent:*"]).
	PrincipalPatterns map[string][]string `yaml:"principal_patterns,omitempty"`
	// PrincipalsExtension overrides the host-certificate extension name that
	// lists the user principals a host accepts. Empty uses the default,
	// certssh-principals@vexxhost.com. Operators running their own CA may set
	// their own name@domain here; the signer must use the same name.
	PrincipalsExtension string   `yaml:"principals_extension,omitempty"`
	TTL                 string   `yaml:"ttl,omitempty"`
	Profiles            Profiles `yaml:"profiles,omitempty"`
	// HostCAPatterns limits which host names the host CA is trusted for.
	HostCAPatterns []string `yaml:"host_ca_patterns,omitempty"`
	// Key overrides agent.key for this context.
	Key string `yaml:"key,omitempty"`
	// KeyType overrides agent.key_type for this context.
	KeyType string `yaml:"key_type,omitempty"`
	// KeyTypeFallback overrides agent.key_type_fallback for this context.
	KeyTypeFallback *bool `yaml:"key_type_fallback,omitempty"`

	Local         *Local        `yaml:"local,omitempty"`
	PersonalKeys  *PersonalKeys `yaml:"personal_keys,omitempty"`
	DelegatedKeys *PersonalKeys `yaml:"delegated_keys,omitempty"`
}

// Login describes how a persona logs in.
type Login struct {
	Method string `yaml:"method,omitempty"`
	Mount  string `yaml:"mount,omitempty"`
	Role   string `yaml:"role,omitempty"`
	// Callback is the OIDC callback mode: client (a localhost listener),
	// direct or device (OpenBao polls; suited to unattended agents).
	Callback string `yaml:"callback,omitempty"`
	// ListenAddress is where the client-mode callback listens; it must
	// match a redirect URI allowed by the role.
	ListenAddress string `yaml:"listen_address,omitempty"`
	// ClientID, TenantID and Scope configure the wam method: Windows asks
	// Entra ID for an access token for Scope on behalf of the ClientID
	// application, and OpenBao's JWT mount (Mount) exchanges it for a token.
	ClientID string `yaml:"client_id,omitempty"`
	TenantID string `yaml:"tenant_id,omitempty"`
	Scope    string `yaml:"scope,omitempty"`
	// Fallback is the login to use when Windows cannot provide a token
	// silently, and on other systems.
	Fallback *Login `yaml:"fallback,omitempty"`
}

// CA names the SSH secrets engine mounts.
type CA struct {
	User string `yaml:"user,omitempty"`
	Host string `yaml:"host,omitempty"`
}

// PersonalKeys names the Transit and KV v2 mounts for a persona.
type PersonalKeys struct {
	TransitMount string   `yaml:"transit_mount"`
	IndexMount   string   `yaml:"index_mount"`
	Owner        KeyOwner `yaml:"owner,omitempty"`
}

// KeyOwner selects where to read the owner's ID from the live token.
// An omitted source uses the entity ID for human sessions only.
type KeyOwner struct {
	Source string `yaml:"source,omitempty"`
	Field  string `yaml:"field,omitempty"`
}

// Sources for KeyOwner.
const (
	OwnerEntityID      = "entity_id"
	OwnerTokenMetadata = "token_metadata"
)

var ownerField = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Mounts are relative API paths. Allow nested mounts but no empty, dot or
// escaped segments that could change the request path.
var mountPath = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9_.-]*(/[A-Za-z0-9_-][A-Za-z0-9_.-]*)*$`)

func (keys *PersonalKeys) validate(field string) error {
	if keys == nil {
		return nil
	}
	if !mountPath.MatchString(keys.TransitMount) {
		return fmt.Errorf("%s.transit_mount must be a relative mount path, for example ssh-keys", field)
	}
	if !mountPath.MatchString(keys.IndexMount) {
		return fmt.Errorf("%s.index_mount must be a relative mount path, for example secret", field)
	}
	switch keys.Owner.Source {
	case "", OwnerEntityID:
		if field == "delegated_keys" {
			return errors.New("delegated_keys.owner.source must be token_metadata")
		}
		if keys.Owner.Field != "" {
			return fmt.Errorf("%s.owner.field requires owner.source token_metadata", field)
		}
	case OwnerTokenMetadata:
		if !ownerField.MatchString(keys.Owner.Field) {
			return fmt.Errorf("%s.owner.field must be an ASCII identifier, for example oid", field)
		}
	default:
		return fmt.Errorf("%s.owner.source %q is not supported", field, keys.Owner.Source)
	}
	return nil
}

// Profiles says where a context's site profile comes from.
type Profiles struct {
	Source string            `yaml:"source,omitempty"`
	Path   string            `yaml:"path,omitempty"`
	Inline []profile.Profile `yaml:"inline,omitempty"`
}

// Local configures the local backend, which signs with a CA key on disk.
type Local struct {
	UserCAKey         string   `yaml:"user_ca_key"`
	HostCAKey         string   `yaml:"host_ca_key,omitempty"`
	TTL               string   `yaml:"ttl,omitempty"`
	AllowedPrincipals []string `yaml:"allowed_principals,omitempty"`
}

// Agent configures the agent process.
type Agent struct {
	Socket string `yaml:"socket,omitempty"`
	// Upstream is another agent whose keys are offered alongside ours;
	// "none" disables the default of using SSH_AUTH_SOCK.
	Upstream string `yaml:"upstream,omitempty"`
	// UnknownHost is what is offered to a host that cannot be identified:
	// recent (the most recently used certificates), all, or none.
	UnknownHost    string `yaml:"unknown_host,omitempty"`
	AllowForwarded bool   `yaml:"allow_forwarded,omitempty"`
	// OfferUpstreamOnMatch also offers other keys to identified hosts,
	// after the certificate.
	OfferUpstreamOnMatch *bool  `yaml:"offer_upstream_on_match,omitempty"`
	Key                  string `yaml:"key,omitempty"`
	// KeyType is the type of key the agent creates for its certificates:
	// ecdsa-p384 (the default) or ed25519.
	KeyType string `yaml:"key_type,omitempty"`
	// KeyTypeFallback lets the agent use an Ed25519 key while a signing role
	// refuses P-384. Unset, it is on only where no key_type is set. A
	// transition aid to remove in 1.0.
	KeyTypeFallback *bool `yaml:"key_type_fallback,omitempty"`
	// LoginOnDemand has the agent open the browser to log in when a host
	// needs a certificate and there is no usable session. A pointer, so a
	// system file or policy can enforce false as well as true.
	LoginOnDemand *bool `yaml:"login_on_demand,omitempty"`
}

// Dir returns certssh's configuration directory.
func Dir() string {
	if d := os.Getenv("CERTSSH_CONFIG_DIR"); d != "" {
		return d
	}
	if d := os.Getenv("XDG_CONFIG_HOME"); d != "" {
		return filepath.Join(d, "certssh")
	}
	return filepath.Join(home(), ".config", "certssh")
}

// StateDir returns where logs and caches go.
func StateDir() string {
	if d := os.Getenv("XDG_STATE_HOME"); d != "" {
		return filepath.Join(d, "certssh")
	}
	return defaultStateDir()
}

// DefaultSocket is the agent socket when none is configured: a socket under
// ~/.certssh, or on Windows the per-user pipe \\.\pipe\certssh-<user SID>.
func DefaultSocket() string {
	return defaultSocket()
}

// KnownHostsFile is the file the host CA line is written to.
func KnownHostsFile() string {
	return filepath.Join(home(), ".ssh", "known_hosts")
}

func home() string {
	h, err := os.UserHomeDir()
	if err != nil {
		return "."
	}
	return h
}

// DefaultPath is the configuration file used when none is given.
func DefaultPath() string {
	return filepath.Join(Dir(), "config.yaml")
}

// SystemPath is the administrator's configuration file, layered under every
// user's: %ProgramData%\certssh\config.yaml on Windows,
// /Library/Application Support/certssh/config.yaml on macOS and
// /etc/certssh/config.yaml elsewhere. CERTSSH_SYSTEM_CONFIG overrides it;
// set to an empty value, it disables the system file.
func SystemPath() string {
	p, _ := systemPath()
	return p
}

// systemPath also reports whether the file must be shown to be under the
// administrator's control: a path the user chose themselves affects only
// them.
func systemPath() (string, bool) {
	if p, ok := os.LookupEnv("CERTSSH_SYSTEM_CONFIG"); ok {
		return p, false
	}
	return defaultSystemPath(), true
}

// SystemKnownHostsFile is the machine-wide known_hosts file OpenSSH reads,
// where an administrator can install the host CA for every user. It is ""
// when the file does not exist or users other than administrators can
// change it. CERTSSH_SYSTEM_KNOWN_HOSTS overrides it; empty disables it.
func SystemKnownHostsFile() string {
	if p, ok := os.LookupEnv("CERTSSH_SYSTEM_KNOWN_HOSTS"); ok {
		return p
	}
	p := defaultSystemKnownHosts()
	if checkSystemFile(p) != nil {
		return ""
	}
	return p
}

// Load reads the user's configuration file, a missing file being an empty
// config, layered over the system file when there is one.
func Load(path string) (*Config, error) {
	if path == "" {
		path = DefaultPath()
	}
	c := &Config{path: path}
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := yaml.Unmarshal(data, c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	c.path = path
	c.userCurrent, c.userAgent = c.Current, c.Agent
	source, managed, err := managedConfig(path)
	if err != nil {
		return nil, err
	}
	if managed != nil {
		if err := c.layer(source, managed); err != nil {
			return nil, err
		}
	}
	if err := c.Validate(); err != nil {
		if c.systemPath != "" {
			return nil, fmt.Errorf("%s (with %s): %w", path, c.systemPath, err)
		}
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	user, err := c.userLayer()
	if err != nil {
		return nil, err
	}
	c.saved, _ = yaml.Marshal(user)
	return c, nil
}

// managedConfig returns the administrator's configuration and where it came
// from: on Windows the certssh policy in the registry (set through the ADMX
// templates, with Intune or Group Policy) when there is one, or else the
// system file. A user file given as the system file is not layered on itself.
func managedConfig(userPath string) (string, *Config, error) {
	values, err := readPolicy()
	if err != nil {
		return "", nil, fmt.Errorf("reading the certssh policy: %w", err)
	}
	if len(values) > 0 {
		p, err := policyConfig(values)
		if err != nil {
			return "", nil, fmt.Errorf("%s: %w", PolicyKey, err)
		}
		return PolicyKey, p, nil
	}
	sys, check := systemPath()
	if sys == "" || sys == userPath {
		return "", nil, nil
	}
	data, err := os.ReadFile(sys)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil, nil
	}
	if err != nil {
		return "", nil, err
	}
	if check {
		if err := checkSystemFile(sys); err != nil {
			return "", nil, fmt.Errorf("refusing the system configuration: %w", err)
		}
	}
	var s Config
	if err := yaml.Unmarshal(data, &s); err != nil {
		return "", nil, fmt.Errorf("%s: %w", sys, err)
	}
	return sys, &s, nil
}

// layer adds the administrator's contexts as managed contexts, uses their
// current context unless the user picked one of their own, and enforces
// every agent setting they make.
func (c *Config) layer(sys string, s *Config) error {
	c.systemPath = sys
	c.managed = map[string]string{}
	if c.Contexts == nil && len(s.Contexts) > 0 {
		c.Contexts = map[string]*Context{}
	}
	for name, ctx := range s.Contexts {
		if _, dup := c.Contexts[name]; dup {
			return fmt.Errorf("context %q is managed by %s; remove it from %s", name, sys, c.path)
		}
		y, err := yaml.Marshal(ctx)
		if err != nil {
			return err
		}
		c.managed[name] = string(y)
		c.Contexts[name] = ctx
	}
	c.systemCurrent = s.Current
	if c.Current == "" || c.Contexts[c.Current] == nil {
		c.Current = s.Current
	}
	c.systemAgent = setFields(s.Agent)
	copyFields(&c.Agent, s.Agent, c.systemAgent)
	return nil
}

// userLayer is what belongs in the user's file: their own contexts, their
// own choice of current context, and the agent settings the system file
// leaves to them. Changing a managed context is refused.
func (c *Config) userLayer() (*Config, error) {
	if c.systemPath == "" {
		return c, nil
	}
	u := &Config{Current: c.Current}
	for name, ctx := range c.Contexts {
		if orig, ok := c.managed[name]; ok {
			cur, err := yaml.Marshal(ctx)
			if err != nil {
				return nil, err
			}
			if string(cur) != orig {
				return nil, fmt.Errorf("context %q is managed by %s; ask your administrator to change it there", name, c.systemPath)
			}
			continue
		}
		if u.Contexts == nil {
			u.Contexts = map[string]*Context{}
		}
		u.Contexts[name] = ctx
	}
	if c.userCurrent == "" && c.Current == c.systemCurrent {
		u.Current = ""
	}
	// Settings the system enforces go back to what the user had.
	u.Agent = c.Agent
	copyFields(&u.Agent, c.userAgent, c.systemAgent)
	return u, nil
}

// setFields lists the Agent fields a file sets, the ones YAML would write.
func setFields(a Agent) []int {
	v := reflect.ValueOf(a)
	var fields []int
	for i := range v.NumField() {
		if !v.Field(i).IsZero() {
			fields = append(fields, i)
		}
	}
	return fields
}

// copyFields copies the listed fields from src to dst.
func copyFields(dst *Agent, src Agent, fields []int) {
	d, s := reflect.ValueOf(dst).Elem(), reflect.ValueOf(src)
	for _, i := range fields {
		d.Field(i).Set(s.Field(i))
	}
}

// Path is the file this config was loaded from.
func (c *Config) Path() string { return c.path }

// SystemFile is where the managed configuration layered under this config
// came from (the system file or the policy registry key), if any.
func (c *Config) SystemFile() string { return c.systemPath }

// CheckManaged reports an error when a managed context was changed, before
// anything (such as a login) is done with the change.
func (c *Config) CheckManaged() error {
	_, err := c.userLayer()
	return err
}

// IsManaged reports whether a context comes from the system file.
func (c *Config) IsManaged(name string) bool {
	_, ok := c.managed[name]
	return ok
}

// Save writes the user's configuration file atomically when it changed. A
// file that is a symlink (a dotfiles checkout) is written through; one that
// resolves into the Nix store is refused with an explanation.
func (c *Config) Save() error {
	if err := c.Validate(); err != nil {
		return err
	}
	user, err := c.userLayer()
	if err != nil {
		return err
	}
	data, err := yaml.Marshal(user)
	if err != nil {
		return err
	}
	if bytes.Equal(data, c.saved) {
		return nil
	}
	target := c.path
	if resolved, err := filepath.EvalSymlinks(c.path); err == nil {
		target = resolved
	}
	if strings.HasPrefix(target, "/nix/store/") {
		return fmt.Errorf("%s is managed by Nix, so certssh cannot change it; make the change in programs.certssh.settings", c.path)
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(target), ".config-*.yaml")
	if err != nil {
		return fmt.Errorf("cannot write %s: %w", c.path, err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), target); err != nil {
		return err
	}
	c.saved = data
	return nil
}

// Validate checks every context and the agent settings.
func (c *Config) Validate() error {
	for name, ctx := range c.Contexts {
		if err := ctx.validate(); err != nil {
			return fmt.Errorf("context %q: %w", name, err)
		}
	}
	if c.Current != "" && c.Contexts[c.Current] == nil {
		return fmt.Errorf("current context %q does not exist", c.Current)
	}
	switch c.Agent.UnknownHost {
	case "", "recent", "all", "none":
	default:
		return fmt.Errorf("agent.unknown_host must be recent, all or none")
	}
	if err := validateKey("agent.key", c.Agent.Key); err != nil {
		return err
	}
	if _, err := keytype.Parse(c.Agent.KeyType); err != nil {
		return fmt.Errorf("agent.key_type %w", err)
	}
	return nil
}

// Where the agent keeps a context's private key: in memory (the default),
// in the TPM, or in the TPM when there is one and in memory otherwise.
const (
	KeyMemory       = "memory"
	KeyTPM          = "tpm"
	KeyTPMPreferred = "tpm-preferred"
)

func validateKey(field, key string) error {
	switch key {
	case "", KeyMemory:
		return nil
	case KeyTPM, KeyTPMPreferred:
		if runtime.GOOS != "windows" {
			return fmt.Errorf("%s %q is supported on Windows only", field, key)
		}
		return nil
	}
	return fmt.Errorf("%s %q must be memory, tpm or tpm-preferred", field, key)
}

// KeyFor returns where the agent keeps a context's key.
func (c *Config) KeyFor(ctx *Context) string {
	key := c.Agent.Key
	if ctx != nil && ctx.Key != "" {
		key = ctx.Key
	}
	if key == "" {
		return KeyMemory
	}
	return key
}

// KeyTypeFor returns the type of key the agent creates for a context.
func (c *Config) KeyTypeFor(ctx *Context) (keytype.Type, error) {
	name := c.Agent.KeyType
	if ctx != nil && ctx.KeyType != "" {
		name = ctx.KeyType
	}
	return keytype.Parse(name)
}

// KeyTypeFallbackFor reports whether a context may use an Ed25519 key while
// its signing role refuses P-384. The most specific key_type_fallback decides;
// without one, choosing a key_type anywhere means that type and no other.
func (c *Config) KeyTypeFallbackFor(ctx *Context) bool {
	if ctx == nil {
		ctx = &Context{}
	}
	for _, set := range []*bool{ctx.KeyTypeFallback, c.Agent.KeyTypeFallback} {
		if set != nil {
			return *set
		}
	}
	return ctx.KeyType == "" && c.Agent.KeyType == ""
}

func (ctx *Context) validate() error {
	switch ctx.BackendName() {
	case "openbao", "vault":
		if ctx.Address == "" {
			return errors.New("address is required")
		}
		u, err := url.Parse(ctx.Address)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return fmt.Errorf("address %q must be an http(s) URL", ctx.Address)
		}
	case "local":
		if ctx.PersonalKeys != nil {
			return errors.New("personal_keys requires the openbao or vault backend")
		}
		if ctx.DelegatedKeys != nil {
			return errors.New("delegated_keys requires the openbao or vault backend")
		}
		if ctx.Local == nil || ctx.Local.UserCAKey == "" {
			return errors.New("local.user_ca_key is required for the local backend")
		}
	default:
		return fmt.Errorf("unknown backend %q", ctx.Backend)
	}
	if err := ctx.PersonalKeys.validate("personal_keys"); err != nil {
		return err
	}
	if err := ctx.DelegatedKeys.validate("delegated_keys"); err != nil {
		return err
	}
	switch ctx.Principals {
	case "", "one", "many":
	default:
		return errors.New("principals must be one or many")
	}
	for persona, patterns := range ctx.PrincipalPatterns {
		for _, p := range patterns {
			if _, err := path.Match(p, ""); err != nil {
				return fmt.Errorf("principal_patterns.%s: %q: %w", persona, p, err)
			}
		}
	}
	if ctx.TTL != "" {
		if _, err := time.ParseDuration(ctx.TTL); err != nil {
			return fmt.Errorf("ttl: %w", err)
		}
	}
	if err := validateKey("key", ctx.Key); err != nil {
		return err
	}
	if _, err := keytype.Parse(ctx.KeyType); err != nil {
		return fmt.Errorf("key_type %w", err)
	}
	for persona, l := range ctx.Login {
		if err := l.validate("login." + persona); err != nil {
			return err
		}
		if l.Method == "wam" && persona != PersonaHuman {
			return fmt.Errorf("login.%s.method wam signs in as the Windows user, so it is for the human persona only", persona)
		}
		if f := l.Fallback; f != nil {
			if err := f.validate("login." + persona + ".fallback"); err != nil {
				return err
			}
			if f.Method == "wam" || f.Fallback != nil {
				return fmt.Errorf("login.%s.fallback must be an oidc or token login", persona)
			}
		}
	}
	switch ctx.Profiles.Source {
	case "", "inline":
		if ctx.Profiles.Path != "" && ctx.Profiles.Source == "inline" {
			return errors.New("profiles.path is only used with source file")
		}
	case "file":
		if ctx.Profiles.Path == "" {
			return errors.New("profiles.path is required with source file")
		}
	default:
		return fmt.Errorf("profiles.source %q is not supported yet (inline or file)", ctx.Profiles.Source)
	}
	return profile.Validate(ctx.Profiles.Inline)
}

func (l Login) validate(field string) error {
	switch l.Method {
	case "", "oidc", "token":
	case "wam":
		if l.ClientID == "" || l.TenantID == "" || l.Scope == "" || l.Mount == "" {
			return fmt.Errorf("%s: the wam method needs client_id, tenant_id, scope and mount (the JWT auth mount)", field)
		}
	default:
		return fmt.Errorf("%s.method %q is not supported", field, l.Method)
	}
	switch l.Callback {
	case "", "client", "direct", "device":
	default:
		return fmt.Errorf("%s.callback must be client, direct or device", field)
	}
	return nil
}

// BackendName returns the backend, defaulting to openbao.
func (ctx *Context) BackendName() string {
	if ctx.Backend == "" {
		return "openbao"
	}
	return ctx.Backend
}

// KeysFor returns only the mounts explicitly configured for this persona.
func (ctx *Context) KeysFor(persona string) *PersonalKeys {
	switch persona {
	case PersonaHuman:
		return ctx.PersonalKeys
	case PersonaAgent:
		return ctx.DelegatedKeys
	default:
		return nil
	}
}

// LoginFor returns the login settings for a persona with defaults applied.
func (ctx *Context) LoginFor(persona string) Login {
	l := withDefaults(ctx.Login[persona], persona)
	if l.Fallback != nil {
		f := withDefaults(*l.Fallback, persona)
		l.Fallback = &f
	}
	return l
}

func withDefaults(l Login, persona string) Login {
	if l.Method == "" {
		l.Method = "oidc"
	}
	if l.Mount == "" {
		if l.Method == "token" {
			l.Mount = "token"
		} else {
			l.Mount = "oidc"
		}
	}
	if l.Callback == "" {
		if persona == PersonaAgent {
			l.Callback = "direct"
		} else {
			l.Callback = "client"
		}
	}
	if l.ListenAddress == "" {
		l.ListenAddress = "localhost:8250"
	}
	return l
}

// UserCA returns the user CA mount.
func (ctx *Context) UserCA() string {
	if ctx.CA.User == "" {
		return "ssh-client-signer"
	}
	return ctx.CA.User
}

// HostCA returns the host CA mount; "-" disables host CA trust.
func (ctx *Context) HostCA() string {
	if ctx.CA.Host == "" {
		return "ssh-host-signer"
	}
	return ctx.CA.Host
}

// RoleFor returns the signing role for a persona.
func (ctx *Context) RoleFor(persona string) string {
	if r := ctx.Roles[persona]; r != "" {
		return r
	}
	return persona
}

// ManyPrincipals reports whether one certificate may carry every principal.
func (ctx *Context) ManyPrincipals() bool { return ctx.Principals == "many" }

// LoadProfiles returns the context's profiles and host CA patterns.
func (ctx *Context) LoadProfiles() ([]profile.Profile, []string, error) {
	if ctx.Profiles.Source == "file" {
		doc, err := profile.Load(expand(ctx.Profiles.Path))
		if err != nil {
			return nil, nil, fmt.Errorf("profiles: %w", err)
		}
		patterns := ctx.HostCAPatterns
		if len(patterns) == 0 {
			patterns = doc.HostCAPatterns
		}
		return doc.Profiles, patterns, nil
	}
	return ctx.Profiles.Inline, ctx.HostCAPatterns, nil
}

// Names returns the context names, current first, then sorted.
func (c *Config) Names() []string {
	names := make([]string, 0, len(c.Contexts))
	for n := range c.Contexts {
		if n != c.Current {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	if c.Contexts[c.Current] != nil {
		names = append([]string{c.Current}, names...)
	}
	return names
}

// Resolve returns the named context, or the current one when name is empty.
func (c *Config) Resolve(name string) (string, *Context, error) {
	if name == "" {
		name = c.Current
	}
	if name == "" {
		if len(c.Contexts) == 1 {
			for n, ctx := range c.Contexts {
				return n, ctx, nil
			}
		}
		return "", nil, errors.New("no context selected; run certssh login <address> first")
	}
	ctx := c.Contexts[name]
	if ctx == nil {
		return "", nil, fmt.Errorf("context %q does not exist", name)
	}
	return name, ctx, nil
}

// SocketPath returns the agent socket.
func (c *Config) SocketPath() string {
	if c.Agent.Socket != "" {
		return expand(c.Agent.Socket)
	}
	return DefaultSocket()
}

// OfferUpstream reports whether identified hosts are also offered other
// keys; it defaults to true.
func (a Agent) OfferUpstream() bool {
	return a.OfferUpstreamOnMatch == nil || *a.OfferUpstreamOnMatch
}

// OnDemand reports whether agent.login_on_demand is on.
func (a Agent) OnDemand() bool { return a.LoginOnDemand != nil && *a.LoginOnDemand }

// UnknownHostPolicy returns agent.unknown_host, defaulting to recent.
func (a Agent) UnknownHostPolicy() string {
	if a.UnknownHost == "" {
		return "recent"
	}
	return a.UnknownHost
}

// Expand replaces a leading ~/ with the home directory.
func Expand(p string) string { return expand(p) }

func expand(p string) string {
	if p == "~" {
		return home()
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, "~"+string(filepath.Separator)) {
		return filepath.Join(home(), p[2:])
	}
	return p
}
