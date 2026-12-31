//go:build windows

package tpmkey

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	ncrypt                          = windows.NewLazySystemDLL("ncrypt.dll")
	procOpenStorageProvider         = ncrypt.NewProc("NCryptOpenStorageProvider")
	procCreatePersistedKey          = ncrypt.NewProc("NCryptCreatePersistedKey")
	procFinalizeKey                 = ncrypt.NewProc("NCryptFinalizeKey")
	procExportKey                   = ncrypt.NewProc("NCryptExportKey")
	procSignHash                    = ncrypt.NewProc("NCryptSignHash")
	procDeleteKey                   = ncrypt.NewProc("NCryptDeleteKey")
	procOpenKey                     = ncrypt.NewProc("NCryptOpenKey")
	procEnumKeys                    = ncrypt.NewProc("NCryptEnumKeys")
	procFreeBuffer                  = ncrypt.NewProc("NCryptFreeBuffer")
	procFreeObject                  = ncrypt.NewProc("NCryptFreeObject")
	platformProvider                = "Microsoft Platform Crypto Provider"
	algECDSAP256                    = "ECDSA_P256"
	algECDSAP384                    = "ECDSA_P384"
	blobECCPublic                   = "ECCPUBLICBLOB"
	errNoMoreItems                  = uintptr(0x8009002A) // NTE_NO_MORE_ITEMS
	ncryptSilentFlag        uintptr = 0x40
)

// Supported reports whether TPM keys can be created on this system.
func Supported() bool { return true }

// status turns an NCrypt SECURITY_STATUS into an error.
func status(op string, r uintptr) error {
	if r == 0 {
		return nil
	}
	return fmt.Errorf("%s: %w", op, windows.Errno(r))
}

func utf16(s string) *uint16 {
	p, _ := windows.UTF16PtrFromString(s)
	return p
}

func openProvider() (uintptr, error) {
	var h uintptr
	r, _, _ := procOpenStorageProvider.Call(uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(utf16(platformProvider))), 0) //nolint:gosec // Win32 API
	if err := status("opening the Platform Crypto Provider (is there a TPM 2.0?)", r); err != nil {
		return 0, err
	}
	return h, nil
}

// Key is a non-exportable ECDSA key in the TPM. It implements
// crypto.Signer.
type Key struct {
	mu     sync.Mutex
	handle uintptr
	name   string
	pub    *ecdsa.PublicKey
}

// New creates a P-256 or P-384 key in the TPM for the current user. It fails
// with ErrUnsupported when the TPM does not implement the curve.
func New(curve elliptic.Curve) (*Key, error) {
	var alg string
	switch curve {
	case elliptic.P256():
		alg = algECDSAP256
	case elliptic.P384():
		alg = algECDSAP384
	default:
		return nil, fmt.Errorf("%s: %w", curve.Params().Name, ErrUnsupported)
	}
	k, err := create(alg)
	if err == nil && k.pub.Curve != curve {
		_ = k.Delete()
		err = fmt.Errorf("the TPM made a %s key instead of %s", k.pub.Curve.Params().Name, curve.Params().Name)
	}
	if err == nil && curve == elliptic.P384() {
		// A TPM may have the curve but not SHA-384, which SSH signs with.
		if err = k.try(); err != nil {
			_ = k.Delete()
		}
	}
	if err != nil {
		var code windows.Errno
		if errors.As(err, &code) && unsupported(uint32(code)) { //nolint:gosec // a SECURITY_STATUS has 32 bits
			err = fmt.Errorf("%w: %w", ErrUnsupported, err)
		}
		return nil, err
	}
	return k, nil
}

// try checks that the TPM signs with a new P-384 key.
func (k *Key) try() error {
	digest := make([]byte, crypto.SHA384.Size())
	if _, err := rand.Read(digest); err != nil {
		return err
	}
	sig, err := k.Sign(rand.Reader, digest, crypto.SHA384)
	if err != nil {
		return err
	}
	if !ecdsa.VerifyASN1(k.pub, digest, sig) {
		return errors.New("the TPM made an invalid P-384 signature")
	}
	return nil
}

func create(alg string) (*Key, error) {
	prov, err := openProvider()
	if err != nil {
		return nil, err
	}
	defer procFreeObject.Call(prov) //nolint:errcheck
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		return nil, err
	}
	name := Prefix + hex.EncodeToString(suffix)
	var h uintptr
	r, _, _ := procCreatePersistedKey.Call(prov, uintptr(unsafe.Pointer(&h)), //nolint:gosec // Win32 API
		uintptr(unsafe.Pointer(utf16(alg))), uintptr(unsafe.Pointer(utf16(name))), 0, 0) //nolint:gosec // Win32 API
	if err := status("creating the TPM key", r); err != nil {
		return nil, err
	}
	k := &Key{handle: h, name: name}
	if r, _, _ := procFinalizeKey.Call(h, ncryptSilentFlag); r != 0 {
		_ = k.Delete()
		return nil, status("finalizing the TPM key", r)
	}
	if k.pub, err = k.export(); err != nil {
		_ = k.Delete()
		return nil, err
	}
	return k, nil
}

func (k *Key) export() (*ecdsa.PublicKey, error) {
	var n uint32
	r, _, _ := procExportKey.Call(k.handle, 0, uintptr(unsafe.Pointer(utf16(blobECCPublic))), 0, 0, 0, uintptr(unsafe.Pointer(&n)), 0) //nolint:gosec // Win32 API
	if err := status("reading the TPM public key", r); err != nil {
		return nil, err
	}
	buf := make([]byte, n)
	r, _, _ = procExportKey.Call(k.handle, 0, uintptr(unsafe.Pointer(utf16(blobECCPublic))), 0, //nolint:gosec // Win32 API
		uintptr(unsafe.Pointer(&buf[0])), uintptr(n), uintptr(unsafe.Pointer(&n)), 0) //nolint:gosec // Win32 API
	if err := status("reading the TPM public key", r); err != nil {
		return nil, err
	}
	return parseECCPublicBlob(buf[:n])
}

// Public implements crypto.Signer.
func (k *Key) Public() crypto.PublicKey { return k.pub }

// Sign signs a digest (SHA-256 for P-256, SHA-384 for P-384) in the TPM and
// returns an ASN.1 signature.
func (k *Key) Sign(_ io.Reader, digest []byte, _ crypto.SignerOpts) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.handle == 0 {
		return nil, errors.New("TPM key was deleted")
	}
	if len(digest) == 0 {
		return nil, errors.New("empty digest")
	}
	sig := make([]byte, 2*((k.pub.Curve.Params().BitSize+7)/8))
	var n uint32
	r, _, _ := procSignHash.Call(k.handle, 0, uintptr(unsafe.Pointer(&digest[0])), uintptr(len(digest)), //nolint:gosec // Win32 API
		uintptr(unsafe.Pointer(&sig[0])), uintptr(len(sig)), uintptr(unsafe.Pointer(&n)), ncryptSilentFlag) //nolint:gosec // Win32 API
	if err := status("signing with the TPM key", r); err != nil {
		return nil, err
	}
	return rawToDER(sig[:n])
}

// Delete removes the key from the TPM's key storage.
func (k *Key) Delete() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.handle == 0 {
		return nil
	}
	r, _, _ := procDeleteKey.Call(k.handle, 0) // also frees the handle
	k.handle = 0
	return status("deleting the TPM key", r)
}

type keyName struct {
	name   *uint16
	algID  *uint16
	legacy uint32
	flags  uint32
}

// DeleteStale deletes the current user's keys an earlier agent left behind
// (one that was killed, for example). Only one agent runs per user, so call
// it once the agent holds its pipe.
func DeleteStale() (int, error) {
	prov, err := openProvider()
	if err != nil {
		return 0, err
	}
	defer procFreeObject.Call(prov) //nolint:errcheck
	var names []string
	var state uintptr
	for {
		var kn *keyName
		r, _, _ := procEnumKeys.Call(prov, 0, uintptr(unsafe.Pointer(&kn)), uintptr(unsafe.Pointer(&state)), ncryptSilentFlag) //nolint:gosec // Win32 API
		if r == errNoMoreItems {
			break
		}
		if err := status("listing TPM keys", r); err != nil {
			return 0, err
		}
		name := windows.UTF16PtrToString(kn.name)
		_, _, _ = procFreeBuffer.Call(uintptr(unsafe.Pointer(kn))) //nolint:gosec // Win32 API
		if strings.HasPrefix(name, Prefix) {
			names = append(names, name)
		}
	}
	if state != 0 {
		_, _, _ = procFreeBuffer.Call(state)
	}
	deleted := 0
	for _, name := range names {
		var h uintptr
		r, _, _ := procOpenKey.Call(prov, uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(utf16(name))), 0, ncryptSilentFlag) //nolint:gosec // Win32 API
		if r != 0 {
			continue
		}
		if r, _, _ := procDeleteKey.Call(h, 0); r == 0 {
			deleted++
		}
	}
	return deleted, nil
}
