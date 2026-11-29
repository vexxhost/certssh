//go:build !windows

package session

// Session files rely on mode 0600 outside Windows.
func protect(data []byte) ([]byte, error) { return data, nil }

func unprotect(data []byte) ([]byte, error) { return data, nil }
