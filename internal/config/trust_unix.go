//go:build !windows

package config

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// checkSystemFile refuses a machine-wide file, or a directory holding it,
// that is not owned by root or that group or others can write, so one user
// cannot configure certssh for everyone.
func checkSystemFile(path string) error {
	for _, p := range []string{path, filepath.Dir(path)} {
		fi, err := os.Stat(p)
		if err != nil {
			return err
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
			return fmt.Errorf("%s is owned by uid %d, not root", p, st.Uid)
		}
		if fi.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("%s can be changed by users other than root (mode %v)", p, fi.Mode().Perm())
		}
	}
	return nil
}
