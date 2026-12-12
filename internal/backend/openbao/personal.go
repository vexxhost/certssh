package openbao

import (
	"context"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/sync/errgroup"

	"github.com/vexxhost/certssh/internal/backend"
	"github.com/vexxhost/certssh/internal/config"
)

const maxPersonalKeys = 64

func (b *Backend) indexPath(owner string) string {
	return b.ctx.PersonalKeys.IndexMount + "/data/certssh/users/" + owner
}

func transitName(owner, name string) string { return owner + "-" + name }

func (b *Backend) transitPath(owner, name string) string {
	return b.ctx.PersonalKeys.TransitMount + "/keys/" + transitName(owner, name)
}

// Always resolve the identity from this token, even for a cached public key.
func (b *Backend) personalOwner(ctx context.Context, s *backend.Session) (string, error) {
	if b.ctx.PersonalKeys == nil {
		return "", errors.New("personal keys are not configured")
	}
	if s.Expired(b.now()) || s.Token == "" {
		return "", backend.ErrSessionExpired
	}
	if s.Persona != config.PersonaHuman || s.Context != b.name {
		return "", fmt.Errorf("%w: personal keys require a human session in this context", backend.ErrDenied)
	}
	c, err := b.with(s.Token)
	if err != nil {
		return "", err
	}
	secret, err := c.Auth().Token().LookupSelfWithContext(ctx)
	if err != nil {
		return "", b.classify(ctx, s, err)
	}
	if secret != nil {
		if owner, _ := secret.Data["entity_id"].(string); backend.ValidOwner(owner) {
			return owner, nil
		}
	}
	return "", errors.New("token lookup returned no valid entity ID")
}

// API secrets decode JSON numbers as json.Number. Zero is never a valid
// version: in Transit it would silently select the latest key at sign time.
func keyVersion(raw any) int {
	n, _ := raw.(json.Number)
	v, err := strconv.Atoi(n.String())
	if err != nil || v < 1 {
		return 0
	}
	return v
}

func (b *Backend) readIndex(ctx context.Context, s *backend.Session, owner string) ([]string, int, error) {
	c, err := b.with(s.Token)
	if err != nil {
		return nil, 0, err
	}
	secret, err := c.Logical().ReadWithContext(ctx, b.indexPath(owner))
	if err != nil {
		return nil, 0, b.classify(ctx, s, err)
	}
	if secret == nil {
		return nil, 0, nil
	}
	metadata, _ := secret.Data["metadata"].(map[string]any)
	version := keyVersion(metadata["version"])
	data, _ := secret.Data["data"].(map[string]any)
	keys, ok := data["keys"].([]any)
	if version == 0 || keyVersion(data["version"]) != 1 || !ok || len(keys) > maxPersonalKeys {
		return nil, 0, errors.New("invalid personal key index or KV v2 metadata")
	}
	names := make([]string, 0, len(keys))
	for _, value := range keys {
		name, _ := value.(string)
		if !backend.ValidKeyName(name) || slices.Contains(names, name) {
			return nil, 0, errors.New("invalid or duplicate name in personal key index")
		}
		names = append(names, name)
	}
	return names, version, nil
}

// PersonalKeys preserves the owner's order while bounding parallel Transit
// requests. A removed Transit key may still have an entry in the index.
func (b *Backend) PersonalKeys(ctx context.Context, s *backend.Session) ([]backend.PersonalKey, error) {
	owner, err := b.personalOwner(ctx, s)
	if err != nil {
		return nil, err
	}
	names, _, err := b.readIndex(ctx, s, owner)
	if err != nil {
		return nil, err
	}
	keys := make([]backend.PersonalKey, len(names))
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(4)
	for i, name := range names {
		g.Go(func() error {
			key, err := b.readPersonalKey(ctx, s, owner, name)
			if err != nil {
				return fmt.Errorf("reading personal key %q: %w", name, err)
			}
			keys[i] = key
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	return slices.DeleteFunc(keys, func(k backend.PersonalKey) bool { return k.PublicKey == nil }), nil
}

func (b *Backend) readPersonalKey(ctx context.Context, s *backend.Session, owner, name string) (backend.PersonalKey, error) {
	var key backend.PersonalKey
	if !backend.ValidKeyName(name) {
		return key, errors.New("invalid personal key name")
	}
	c, err := b.with(s.Token)
	if err != nil {
		return key, err
	}
	secret, err := c.Logical().ReadWithContext(ctx, b.transitPath(owner, name))
	if err != nil {
		return key, b.classify(ctx, s, err)
	}
	if secret == nil {
		return key, nil
	}
	d := secret.Data
	version := keyVersion(d["latest_version"])
	if version == 0 || d["name"] != transitName(owner, name) || d["supports_signing"] != true ||
		d["derived"] != false || d["exportable"] != false || d["allow_plaintext_backup"] != false || d["soft_deleted"] == true {
		return key, errors.New("invalid or unsafe Transit signing key metadata")
	}
	versions, _ := d["keys"].(map[string]any)
	latest, _ := versions[strconv.Itoa(version)].(map[string]any)
	encoded, _ := latest["public_key"].(string)
	kind, _ := d["type"].(string)
	pub, err := transitPublicKey(kind, encoded)
	if err != nil {
		return key, err
	}
	return backend.PersonalKey{Name: name, Owner: owner, Version: version, PublicKey: pub}, nil
}

func transitPublicKey(kind, encoded string) (ssh.PublicKey, error) {
	switch kind {
	case "ed25519":
		pub, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return nil, errors.New("invalid Transit Ed25519 public key")
		}
		return ssh.NewPublicKey(ed25519.PublicKey(pub))
	case "rsa-2048", "rsa-3072", "rsa-4096":
		block, rest := pem.Decode([]byte(encoded))
		if block == nil || block.Type != "PUBLIC KEY" || len(rest) > 0 {
			return nil, errors.New("invalid Transit RSA public key PEM")
		}
		pub, err := x509.ParsePKIXPublicKey(block.Bytes)
		r, ok := pub.(*rsa.PublicKey)
		if err != nil || !ok || kind != fmt.Sprintf("rsa-%d", r.N.BitLen()) {
			return nil, errors.New("invalid Transit RSA public key or key size")
		}
		return ssh.NewPublicKey(r)
	default:
		return nil, errors.New("unsupported Transit key type")
	}
}

// SignPersonal pins both the request and the returned signature to the key
// version advertised to SSH. Transit defaults to PSS, which SSH does not use.
func (b *Backend) SignPersonal(ctx context.Context, s *backend.Session, k backend.PersonalKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	if !backend.ValidKeyName(k.Name) || k.PublicKey == nil || k.Version < 1 {
		return nil, errors.New("invalid personal key")
	}
	req := map[string]any{"key_version": k.Version, "input": base64.StdEncoding.EncodeToString(data)}
	var format string
	switch {
	case k.PublicKey.Type() == ssh.KeyAlgoED25519 && flags == 0:
		format = ssh.KeyAlgoED25519
	case k.PublicKey.Type() == ssh.KeyAlgoRSA && flags == agent.SignatureFlagRsaSha256:
		format = ssh.KeyAlgoRSASHA256
		req["hash_algorithm"] = "sha2-256"
		req["signature_algorithm"] = "pkcs1v15"
	case k.PublicKey.Type() == ssh.KeyAlgoRSA && flags == agent.SignatureFlagRsaSha512:
		format = ssh.KeyAlgoRSASHA512
		req["hash_algorithm"] = "sha2-512"
		req["signature_algorithm"] = "pkcs1v15"
	default:
		return nil, errors.New("unsupported SSH signature algorithm")
	}
	owner, err := b.personalOwner(ctx, s)
	if err != nil {
		return nil, err
	}
	if k.Owner != owner {
		return nil, fmt.Errorf("%w: personal key belongs to another entity", backend.ErrDenied)
	}
	c, err := b.with(s.Token)
	if err != nil {
		return nil, err
	}
	path := b.ctx.PersonalKeys.TransitMount + "/sign/" + transitName(owner, k.Name)
	secret, err := c.Logical().WriteWithContext(ctx, path, req)
	if err != nil {
		return nil, b.classify(ctx, s, err)
	}
	if secret == nil || keyVersion(secret.Data["key_version"]) != k.Version {
		return nil, errors.New("missing or incorrect Transit signature version")
	}
	signature, _ := secret.Data["signature"].(string)
	encoded, ok := strings.CutPrefix(signature, fmt.Sprintf("vault:v%d:", k.Version))
	blob, err := base64.StdEncoding.DecodeString(encoded)
	if !ok || err != nil {
		return nil, errors.New("invalid Transit signature encoding or version")
	}
	sig := &ssh.Signature{Format: format, Blob: blob}
	if err := k.PublicKey.Verify(data, sig); err != nil {
		return nil, fmt.Errorf("verifying Transit signature: %w", err)
	}
	return sig, nil
}
