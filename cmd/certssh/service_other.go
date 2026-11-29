//go:build !windows

package main

import "errors"

func cmdService(*globals, []string) error {
	return errors.New("certssh service is the Windows launcher service; use certssh agent install on this system")
}
