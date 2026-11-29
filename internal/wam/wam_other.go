//go:build !windows

package wam

import "context"

// Token is unavailable outside Windows.
func Token(context.Context, string, string, string) (string, error) {
	return "", ErrUnsupported
}
