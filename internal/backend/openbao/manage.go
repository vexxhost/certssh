package openbao

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/openbao/openbao/api/v2"
	"golang.org/x/crypto/ssh"

	"github.com/vexxhost/certssh/internal/backend"
)

// GeneratePersonal creates a new non-exportable Transit key and enrolls it.
func (b *Backend) GeneratePersonal(ctx context.Context, s *backend.Session, name, keyType string) (backend.PersonalKey, error) {
	return b.createPersonal(ctx, s, name, keyType, nil)
}

// ImportPersonal accepts private keys as returned by ssh.ParseRawPrivateKey.
func (b *Backend) ImportPersonal(ctx context.Context, s *backend.Session, name string, privateKey any) (backend.PersonalKey, error) {
	if p, ok := privateKey.(*ed25519.PrivateKey); ok && p != nil {
		privateKey = *p // PKCS#8 marshaling takes the value, not the pointer.
	}
	switch k := privateKey.(type) {
	case ed25519.PrivateKey:
		if len(k) == ed25519.PrivateKeySize && k.Equal(ed25519.NewKeyFromSeed(k.Seed())) {
			return b.createPersonal(ctx, s, name, "ed25519", k)
		}
	case *ecdsa.PrivateKey:
		if k != nil && k.Curve == elliptic.P384() {
			return b.createPersonal(ctx, s, name, "ecdsa-p384", k)
		}
	case *rsa.PrivateKey:
		if k != nil && k.N != nil && k.Validate() == nil {
			return b.createPersonal(ctx, s, name, fmt.Sprintf("rsa-%d", k.N.BitLen()), k)
		}
	}
	return backend.PersonalKey{}, errors.New("expected a valid ECDSA P-384, Ed25519 or RSA private key")
}

func (b *Backend) createPersonal(ctx context.Context, s *backend.Session, name, keyType string, private crypto.Signer) (backend.PersonalKey, error) {
	var zero backend.PersonalKey
	if err := backend.CheckPersonalKeyType(keyType); err != nil {
		return zero, err
	}
	owner, err := b.keyOwner(ctx, s, name)
	if err != nil {
		return zero, err
	}
	if strings.HasPrefix(name, newerPrefix) {
		return zero, fmt.Errorf("key names cannot start with %q", newerPrefix)
	}
	if keyType == "ecdsa-p384" && len(name) > maxNewName {
		return zero, errNameTooLong
	}
	// Check both stores: removed keys still exist in Transit, and a stale
	// index entry would expose the new key before verification.
	names, _, err := b.readIndex(ctx, s, owner)
	if err != nil {
		return zero, err
	}
	if slices.ContainsFunc(names, isEntryFor(name)) {
		return zero, fmt.Errorf("key %q is already enrolled", name)
	}
	if len(names) >= maxPersonalKeys {
		return zero, errors.New("personal key index is full")
	}
	existing, err := b.readPersonalKey(ctx, s, owner, name)
	if err != nil {
		return zero, err
	}
	if existing.PublicKey != nil {
		return zero, fmt.Errorf("key %q already exists in Transit; to enroll it use certssh keys add %s", name, name)
	}
	c, err := b.with(s.Token)
	if err != nil {
		return zero, err
	}
	path := b.transitPath(s, owner, name)
	params := map[string]any{"type": keyType, "exportable": false, "allow_plaintext_backup": false}
	var expected ssh.PublicKey
	if private != nil {
		expected, err = ssh.NewPublicKey(private.Public())
		if err != nil {
			return zero, err
		}
		ciphertext, err := b.wrapPersonal(ctx, s, c, private)
		if err != nil {
			return zero, fmt.Errorf("wrapping private key: %w", err)
		}
		path += "/import"
		params["ciphertext"] = ciphertext
		params["hash_function"] = "SHA256"
	}
	resp, err := c.Logical().WriteWithContext(ctx, path, params)
	if err != nil {
		err = b.classify(ctx, s, err)
		if errors.Is(err, backend.ErrDenied) {
			err = fmt.Errorf("%w; the policy must allow Transit type %q", err, keyType)
			if keyType == "ecdsa-p384" {
				err = fmt.Errorf(`%w, and hash_algorithm "sha2-384" to sign with it`, err)
			}
			if private == nil {
				err = fmt.Errorf("%w, or choose another type with -type", err)
			}
		}
		return zero, fmt.Errorf("creating Transit key %q: %w", name, err)
	}
	// Transit can return success with a warning for an existing key.
	if resp != nil && len(resp.Warnings) != 0 {
		return zero, fmt.Errorf("could not confirm creation of %q in Transit: %s; check the key before using certssh keys add %s", name, cleanErrors(resp.Warnings), name)
	}
	key, err := b.readPersonalKey(ctx, s, owner, name)
	if err == nil && key.PublicKey == nil {
		err = errors.New("no public key returned by Transit")
	}
	if err == nil {
		if key.Version != 1 || !matchesPersonalType(key.PublicKey, keyType) {
			return zero, fmt.Errorf("unexpected version or type for new key %q; refusing to enroll it", name)
		}
		if expected != nil && ssh.FingerprintSHA256(key.PublicKey) != ssh.FingerprintSHA256(expected) {
			return zero, fmt.Errorf("imported key %q has a different fingerprint; refusing to enroll it", name)
		}
		err = b.changeIndex(ctx, s, owner, name, indexEntry(key), entriesFor(key))
	}
	if err != nil {
		return zero, fmt.Errorf("created Transit key %q but could not enroll it: %w; verify the key and run certssh keys add %s", name, err, name)
	}
	return key, nil
}

func matchesPersonalType(public ssh.PublicKey, keyType string) bool {
	switch keyType {
	case "ed25519":
		return public.Type() == ssh.KeyAlgoED25519
	case "ecdsa-p384":
		return public.Type() == ssh.KeyAlgoECDSA384
	}
	pub, ok := public.(ssh.CryptoPublicKey)
	if !ok {
		return false
	}
	r, ok := pub.CryptoPublicKey().(*rsa.PublicKey)
	return ok && keyType == fmt.Sprintf("rsa-%d", r.N.BitLen())
}

func (b *Backend) keyOwner(ctx context.Context, s *backend.Session, name string) (string, error) {
	if !backend.ValidKeyName(name) {
		return "", fmt.Errorf("invalid personal key name %q", name)
	}
	return b.managementOwner(ctx, s)
}

// AddPersonal enrolls an existing key in the session owner's index.
func (b *Backend) AddPersonal(ctx context.Context, s *backend.Session, name string) (backend.PersonalKey, error) {
	owner, err := b.keyOwner(ctx, s, name)
	if err != nil {
		return backend.PersonalKey{}, err
	}
	key, err := b.readPersonalKey(ctx, s, owner, name)
	if err != nil {
		return backend.PersonalKey{}, err
	}
	if key.PublicKey == nil {
		return backend.PersonalKey{}, fmt.Errorf("no Transit key named %q", name)
	}
	entry := indexEntry(key)
	if !backend.ValidKeyName(entry) {
		return backend.PersonalKey{}, errNameTooLong
	}
	if err := b.changeIndex(ctx, s, owner, name, entry, entriesFor(key)); err != nil {
		return backend.PersonalKey{}, err
	}
	return key, nil
}

// RemovePersonal only hides the key. It never revokes or deletes it.
func (b *Backend) RemovePersonal(ctx context.Context, s *backend.Session, name string) error {
	owner, err := b.keyOwner(ctx, s, name)
	if err != nil {
		return err
	}
	// Which entry is this key's? Hiding a key must also work when it is gone or
	// unusable, so any failure to read it leaves both.
	mine := isEntryFor(name)
	if key, err := b.readPersonalKey(ctx, s, owner, name); err == nil && key.PublicKey != nil {
		mine = entriesFor(key)
	}
	return b.changeIndex(ctx, s, owner, name, "", mine)
}

// maxNewName leaves room for newerPrefix in the 64 characters of an entry.
const maxNewName = 64 - len(newerPrefix)

var errNameTooLong = fmt.Errorf("the name of an ecdsa-p384 key must be at most %d characters", maxNewName)

// indexEntry is how the index lists a key.
func indexEntry(k backend.PersonalKey) string {
	if readableByV09(k.PublicKey) {
		return k.Name
	}
	return newerPrefix + k.Name
}

// isEntryFor matches both ways the index can list a key.
func isEntryFor(name string) func(string) bool {
	return func(entry string) bool { return entry == name || entry == newerPrefix+name }
}

// entriesFor matches the entries that stand for a key. For a type 0.9 can read,
// one with the prefix is another key, whose name starts with it.
func entriesFor(k backend.PersonalKey) func(string) bool {
	if readableByV09(k.PublicKey) {
		return func(entry string) bool { return entry == k.Name }
	}
	return isEntryFor(k.Name)
}

// changeIndex replaces the entries that are mine with entry, or removes them
// when it is empty. Only retry a conflicting KV write. Never repeat a Transit operation.
func (b *Backend) changeIndex(ctx context.Context, s *backend.Session, owner, name, entry string, mine func(string) bool) error {
	c, err := b.with(s.Token)
	if err != nil {
		return err
	}
	for range 5 {
		names, version, err := b.readIndex(ctx, s, owner)
		if err != nil {
			return err
		}
		before := slices.Clone(names)
		i := slices.IndexFunc(names, mine)
		names = slices.DeleteFunc(names, mine)
		switch {
		case entry == "" && i < 0:
			return fmt.Errorf("key %q is not enrolled", name)
		case entry != "" && i < 0:
			if len(names) >= maxPersonalKeys {
				return errors.New("personal key index is full")
			}
			names = append(names, entry)
		case entry != "":
			names = slices.Insert(names, i, entry)
		}
		if slices.Equal(names, before) {
			return nil
		}
		_, err = c.Logical().WriteWithContext(ctx, b.indexPath(s, owner), map[string]any{
			"options": map[string]int{"cas": version},
			"data":    map[string]any{"version": 1, "keys": names},
		})
		if err == nil {
			return nil
		}
		var re *api.ResponseError
		if !errors.As(err, &re) || re.StatusCode != http.StatusBadRequest || !strings.Contains(cleanErrors(re.Errors), "check-and-set parameter did not match") {
			return b.classify(ctx, s, err)
		}
	}
	return errors.New("personal key index changed repeatedly; please retry")
}
