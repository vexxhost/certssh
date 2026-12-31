package openbao

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"regexp"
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

func (b *Backend) indexPath(s *backend.Session, owner string) string {
	return b.ctx.KeysFor(s.Persona).IndexMount + "/data/certssh/users/" + owner
}

func transitName(owner, name string) string { return owner + "-" + name }

func (b *Backend) transitPath(s *backend.Session, owner, name string) string {
	return b.ctx.KeysFor(s.Persona).TransitMount + "/keys/" + transitName(owner, name)
}

// Management always requires a human session, never a delegation.
func (b *Backend) managementOwner(ctx context.Context, s *backend.Session) (string, error) {
	if s == nil || s.Persona != config.PersonaHuman {
		return "", fmt.Errorf("%w: managing personal keys requires a human session", backend.ErrDenied)
	}
	return b.PersonalOwner(ctx, s)
}

var ownerUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// PersonalOwner resolves ownership from the live session on every operation.
// Mount ACLs independently restrict access using the verified alias name.
func (b *Backend) PersonalOwner(ctx context.Context, s *backend.Session) (string, error) {
	if s.Expired(b.now()) || s.Token == "" {
		return "", backend.ErrSessionExpired
	}
	mounts := b.ctx.KeysFor(s.Persona)
	if s.Context != b.name || mounts == nil {
		return "", fmt.Errorf("%w: key access not configured for this session", backend.ErrDenied)
	}
	c, err := b.with(s.Token)
	if err != nil {
		return "", err
	}
	secret, err := c.Auth().Token().LookupSelfWithContext(ctx)
	if err != nil {
		return "", b.classify(ctx, s, err)
	}
	if secret == nil {
		return "", backend.ErrDenied
	}
	return personalOwner(s.Persona, mounts, secret.Data)
}

// personalOwner applies the same live token checks at login and at use.
func personalOwner(persona string, mounts *config.PersonalKeys, data map[string]any) (string, error) {
	// A group grant alone must not opt every login into delegation.
	policies, _ := data["policies"].([]any)
	delegated := slices.Contains(policies, any("certssh-delegated"))
	if persona == config.PersonaAgent {
		if !delegated || mounts.Owner.Source != config.OwnerTokenMetadata {
			return "", fmt.Errorf("%w: agent login requires certssh-delegated and a mapped owner", backend.ErrDenied)
		}
		ttl, maximum := positiveInt(data["ttl"]), positiveInt(data["explicit_max_ttl"])
		if ttl == 0 || maximum == 0 || ttl > maximum {
			return "", fmt.Errorf("%w: delegated login requires a positive TTL within a finite explicit_max_ttl", backend.ErrDenied)
		}
	} else if delegated {
		return "", fmt.Errorf("%w: delegated tokens require -as agent", backend.ErrDenied)
	}
	switch mounts.Owner.Source {
	case "", config.OwnerEntityID:
		owner, _ := data["entity_id"].(string)
		if !backend.ValidOwner(owner) {
			return "", errors.New("token lookup returned no valid entity ID")
		}
		return owner, nil
	case config.OwnerTokenMetadata:
		meta, _ := data["meta"].(map[string]any)
		owner, _ := meta[mounts.Owner.Field].(string)
		// Fixed-width IDs cannot collide across the owner-name prefix boundary.
		if !ownerUUID.MatchString(owner) || owner == "00000000-0000-0000-0000-000000000000" {
			return "", fmt.Errorf("%w: token metadata %q must be a lowercase UUID", backend.ErrDenied, mounts.Owner.Field)
		}
		return owner, nil
	default:
		return "", backend.ErrDenied
	}
}

// API secrets decode JSON numbers as json.Number. Zero is never a valid
// version: in Transit it would silently select the latest key at sign time.
func positiveInt(raw any) int {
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
	secret, err := c.Logical().ReadWithContext(ctx, b.indexPath(s, owner))
	if err != nil {
		return nil, 0, b.classify(ctx, s, err)
	}
	if secret == nil {
		return nil, 0, nil
	}
	metadata, _ := secret.Data["metadata"].(map[string]any)
	version := positiveInt(metadata["version"])
	data, _ := secret.Data["data"].(map[string]any)
	keys, ok := data["keys"].([]any)
	if version == 0 || positiveInt(data["version"]) != 1 || !ok || len(keys) > maxPersonalKeys {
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

// newerPrefix marks the index entry of a key whose type certssh 0.9 cannot
// read. That version offers no key at all if it finds one, but skips a name with
// no Transit key and keeps it when it edits the index. So it looks for
// <owner>-v2--<name>, finds nothing, and goes on to the keys it can read. The
// Transit key itself has no prefix.
const newerPrefix = "v2--"

// readableByV09 reports whether certssh 0.9 can read keys of this type.
func readableByV09(k ssh.PublicKey) bool {
	return k.Type() == ssh.KeyAlgoED25519 || k.Type() == ssh.KeyAlgoRSA
}

// errUnknownType is for a sound Transit key of a type this version cannot use.
type errUnknownType struct{ name, kind string }

func (e errUnknownType) Error() string {
	return fmt.Sprintf("personal key %q has type %q, which this version of certssh does not support; upgrade certssh to use it", e.name, e.kind)
}

// readEntry reads the key an index entry stands for.
func (b *Backend) readEntry(ctx context.Context, s *backend.Session, owner, entry string) (backend.PersonalKey, error) {
	if name, ok := strings.CutPrefix(entry, newerPrefix); ok && backend.ValidKeyName(name) {
		key, err := b.readPersonalKey(ctx, s, owner, name)
		if err != nil || (key.PublicKey != nil && !readableByV09(key.PublicKey)) {
			return key, err
		}
		// Either that key is gone, or this is not a marked entry: 0.9 allowed
		// names that start with the prefix. A policy that lists exact key paths
		// denies the second read.
		key, err = b.readPersonalKey(ctx, s, owner, entry)
		if errors.Is(err, backend.ErrDenied) {
			return backend.PersonalKey{}, nil
		}
		return key, err
	}
	return b.readPersonalKey(ctx, s, owner, entry)
}

// PersonalKeys preserves the owner's order while bounding parallel Transit
// requests. A removed Transit key may still have an entry in the index. A key of
// an unknown type is left out with a warning, so that it does not hide the rest;
// any other problem with a key fails the whole list.
func (b *Backend) PersonalKeys(ctx context.Context, s *backend.Session) ([]backend.PersonalKey, []string, error) {
	owner, err := b.PersonalOwner(ctx, s)
	if err != nil {
		return nil, nil, err
	}
	entries, _, err := b.readIndex(ctx, s, owner)
	if err != nil {
		return nil, nil, err
	}
	found := make([]backend.PersonalKey, len(entries))
	skipped := make([]string, len(entries))
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(4)
	for i, entry := range entries {
		g.Go(func() error {
			key, err := b.readEntry(ctx, s, owner, entry)
			var unknown errUnknownType
			if errors.As(err, &unknown) {
				skipped[i] = unknown.Error()
				return nil
			}
			if err != nil {
				return fmt.Errorf("reading personal key %q: %w", entry, err)
			}
			found[i] = key
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, nil, err
	}
	var keys []backend.PersonalKey
	for _, k := range found {
		// A name can be in the index both with and without the prefix.
		if k.PublicKey != nil && !slices.ContainsFunc(keys, func(o backend.PersonalKey) bool { return o.Name == k.Name }) {
			keys = append(keys, k)
		}
	}
	return keys, slices.Compact(slices.DeleteFunc(skipped, func(w string) bool { return w == "" })), nil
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
	secret, err := c.Logical().ReadWithContext(ctx, b.transitPath(s, owner, name))
	if err != nil {
		return key, b.classify(ctx, s, err)
	}
	if secret == nil {
		return key, nil
	}
	d := secret.Data
	version := positiveInt(d["latest_version"])
	if version == 0 || d["name"] != transitName(owner, name) || d["supports_signing"] != true ||
		d["derived"] != false || d["exportable"] != false || d["allow_plaintext_backup"] != false || d["soft_deleted"] == true {
		return key, errors.New("invalid or unsafe Transit signing key metadata")
	}
	versions, _ := d["keys"].(map[string]any)
	latest, _ := versions[strconv.Itoa(version)].(map[string]any)
	encoded, _ := latest["public_key"].(string)
	kind, _ := d["type"].(string)
	if kind == "" {
		return key, errors.New("missing Transit key type")
	}
	if !slices.Contains(backend.PersonalKeyTypes, kind) {
		return key, errUnknownType{name, kind}
	}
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
	case "ecdsa-p384":
		pub, err := publicKeyPEM(encoded)
		k, ok := pub.(*ecdsa.PublicKey)
		if err != nil || !ok || k.Curve != elliptic.P384() {
			return nil, errors.New("invalid Transit ECDSA P-384 public key")
		}
		return ssh.NewPublicKey(k)
	case "rsa-2048", "rsa-3072", "rsa-4096":
		pub, err := publicKeyPEM(encoded)
		r, ok := pub.(*rsa.PublicKey)
		if err != nil || !ok || kind != fmt.Sprintf("rsa-%d", r.N.BitLen()) {
			return nil, errors.New("invalid Transit RSA public key or key size")
		}
		return ssh.NewPublicKey(r)
	default:
		return nil, errors.New("unsupported Transit key type")
	}
}

func publicKeyPEM(encoded string) (any, error) {
	block, rest := pem.Decode([]byte(encoded))
	if block == nil || block.Type != "PUBLIC KEY" || len(rest) > 0 {
		return nil, errors.New("invalid Transit public key PEM")
	}
	return x509.ParsePKIXPublicKey(block.Bytes)
}

// sshECDSA turns the ASN.1 signature Transit returns into the two integers SSH
// expects (RFC 5656 section 3.1.2).
func sshECDSA(der []byte) ([]byte, error) {
	var sig struct{ R, S *big.Int }
	if rest, err := asn1.Unmarshal(der, &sig); err != nil || len(rest) > 0 {
		return nil, errors.New("invalid Transit ECDSA signature")
	}
	return ssh.Marshal(sig), nil
}

// SignPersonal pins both the request and the returned signature to the key
// version advertised to SSH. Transit defaults to PSS for RSA and to SHA-256 for
// every ECDSA curve, neither of which SSH uses with these keys.
func (b *Backend) SignPersonal(ctx context.Context, s *backend.Session, k backend.PersonalKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	if !backend.ValidKeyName(k.Name) || k.PublicKey == nil || k.Version < 1 {
		return nil, errors.New("invalid personal key")
	}
	req := map[string]any{"key_version": k.Version, "input": base64.StdEncoding.EncodeToString(data)}
	var format string
	switch {
	case k.PublicKey.Type() == ssh.KeyAlgoED25519 && flags == 0:
		format = ssh.KeyAlgoED25519
	case k.PublicKey.Type() == ssh.KeyAlgoECDSA384 && flags == 0:
		format = ssh.KeyAlgoECDSA384
		req["hash_algorithm"] = "sha2-384"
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
	owner, err := b.PersonalOwner(ctx, s)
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
	path := b.ctx.KeysFor(s.Persona).TransitMount + "/sign/" + transitName(owner, k.Name)
	secret, err := c.Logical().WriteWithContext(ctx, path, req)
	if err != nil {
		err = b.classify(ctx, s, err)
		if errors.Is(err, backend.ErrDenied) && format == ssh.KeyAlgoECDSA384 {
			err = fmt.Errorf(`%w; the policy must allow hash_algorithm "sha2-384"`, err)
		}
		return nil, err
	}
	if secret == nil || positiveInt(secret.Data["key_version"]) != k.Version {
		return nil, errors.New("missing or incorrect Transit signature version")
	}
	signature, _ := secret.Data["signature"].(string)
	encoded, ok := strings.CutPrefix(signature, fmt.Sprintf("vault:v%d:", k.Version))
	blob, err := base64.StdEncoding.DecodeString(encoded)
	if !ok || err != nil {
		return nil, errors.New("invalid Transit signature encoding or version")
	}
	if format == ssh.KeyAlgoECDSA384 {
		if blob, err = sshECDSA(blob); err != nil {
			return nil, err
		}
	}
	sig := &ssh.Signature{Format: format, Blob: blob}
	if err := k.PublicKey.Verify(data, sig); err != nil {
		return nil, fmt.Errorf("verifying Transit signature: %w", err)
	}
	return sig, nil
}
