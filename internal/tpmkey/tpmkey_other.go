//go:build !windows

package tpmkey

import (
	"crypto"
	"crypto/elliptic"
	"errors"
	"io"
)

var errWindowsOnly = errors.New("TPM keys are supported on Windows only")

// Supported reports whether TPM keys can be created on this system.
func Supported() bool { return false }

// Key is unavailable outside Windows.
type Key struct{}

// New fails outside Windows.
func New(elliptic.Curve) (*Key, error) { return nil, errWindowsOnly }

// Public implements crypto.Signer.
func (*Key) Public() crypto.PublicKey { return nil }

// Sign implements crypto.Signer.
func (*Key) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errWindowsOnly
}

// Delete does nothing outside Windows.
func (*Key) Delete() error { return nil }

// DeleteStale does nothing outside Windows.
func DeleteStale() (int, error) { return 0, nil }
