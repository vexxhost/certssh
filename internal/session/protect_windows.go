//go:build windows

package session

import (
	"bytes"
	"fmt"
	"math"
	"unsafe"

	"golang.org/x/sys/windows"
)

// magic marks a DPAPI-encrypted session file. Files without it are plain
// JSON written by earlier versions; they are read as is and encrypted on the
// next save.
var magic = []byte("certssh-dpapi:")

var entropy = []byte("certssh session")

func protect(data []byte) ([]byte, error) {
	out, err := cryptData(data, true)
	if err != nil {
		return nil, fmt.Errorf("encrypting the session: %w", err)
	}
	return append(append([]byte{}, magic...), out...), nil
}

func unprotect(data []byte) ([]byte, error) {
	if !bytes.HasPrefix(data, magic) {
		return data, nil
	}
	out, err := cryptData(data[len(magic):], false)
	if err != nil {
		return nil, fmt.Errorf("decrypting the session (was it written by another Windows user?): %w", err)
	}
	return out, nil
}

func cryptData(in []byte, encrypt bool) ([]byte, error) {
	if len(in) == 0 {
		return nil, fmt.Errorf("no data")
	}
	if len(in) > math.MaxInt32 {
		return nil, fmt.Errorf("session too large")
	}
	inBlob := windows.DataBlob{Size: uint32(len(in)), Data: &in[0]}            //nolint:gosec // bounded above
	entBlob := windows.DataBlob{Size: uint32(len(entropy)), Data: &entropy[0]} //nolint:gosec // constant length
	var out windows.DataBlob
	var err error
	if encrypt {
		err = windows.CryptProtectData(&inBlob, nil, &entBlob, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	} else {
		err = windows.CryptUnprotectData(&inBlob, nil, &entBlob, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	}
	if err != nil {
		return nil, err
	}
	// DPAPI allocates the output with LocalAlloc.
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data))) //nolint:errcheck,gosec // Win32 API
	return bytes.Clone(unsafe.Slice(out.Data, out.Size)), nil         //nolint:gosec // Win32 API
}
