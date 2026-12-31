package backend

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// PersonalKeyTypes are the Transit key types a new personal key can have, the
// default first.
var PersonalKeyTypes = []string{"ecdsa-p384", "ed25519", "rsa-2048", "rsa-3072", "rsa-4096"}

// CheckPersonalKeyType refuses types that are not in PersonalKeyTypes.
func CheckPersonalKeyType(name string) error {
	if slices.Contains(PersonalKeyTypes, name) {
		return nil
	}
	return fmt.Errorf("key type %q must be one of %s", name, strings.Join(PersonalKeyTypes, ", "))
}

// PersonalKey is public metadata for a single version of an owner's remote key.
type PersonalKey struct {
	Name      string
	PublicKey ssh.PublicKey
	Version   int
	Owner     string
}

// PersonalSigner is the part of a personal key store the SSH agent uses.
type PersonalSigner interface {
	// PersonalKeys returns the enrolled keys, and a warning for each one this
	// version cannot use.
	PersonalKeys(context.Context, *Session) (keys []PersonalKey, warnings []string, err error)
	SignPersonal(context.Context, *Session, PersonalKey, []byte, agent.SignatureFlags) (*ssh.Signature, error)
}

// PersonalKeys adds owner operations used by the CLI, never by the agent socket.
type PersonalKeys interface {
	PersonalSigner
	PersonalOwner(context.Context, *Session) (string, error)
	ImportPersonal(ctx context.Context, s *Session, name string, privateKey any) (PersonalKey, error)
	GeneratePersonal(ctx context.Context, s *Session, name, keyType string) (PersonalKey, error)
	AddPersonal(ctx context.Context, s *Session, name string) (PersonalKey, error)
	RemovePersonal(ctx context.Context, s *Session, name string) error
}

var (
	keyName = regexp.MustCompile(`^[a-z0-9]([a-z0-9_-]{0,62}[a-z0-9])?$`)
	ownerID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$`)
)

// ValidKeyName limits user input to a single portable name component.
func ValidKeyName(name string) bool { return keyName.MatchString(name) }

// ValidOwner rejects empty identities and path or policy metacharacters.
func ValidOwner(id string) bool { return ownerID.MatchString(id) }
