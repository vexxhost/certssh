//go:build !windows

package tpmkey

import (
	"crypto"
	"errors"
	"io"
)

var errUnsupported = errors.New("TPM keys are supported on Windows only")

// Supported reports whether TPM keys can be created on this system.
func Supported() bool { return false }

// Key is unavailable outside Windows.
type Key struct{}

// New fails outside Windows.
func New() (*Key, error) { return nil, errUnsupported }

// Public implements crypto.Signer.
func (*Key) Public() crypto.PublicKey { return nil }

// Sign implements crypto.Signer.
func (*Key) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errUnsupported
}

// Delete does nothing outside Windows.
func (*Key) Delete() error { return nil }

// DeleteStale does nothing outside Windows.
func DeleteStale() (int, error) { return 0, nil }
