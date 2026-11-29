// Package wam gets Entra ID access tokens from Windows' Web Account Manager,
// the broker that holds the user's Windows sign-in (its Primary Refresh
// Token, protected by the TPM). A token comes back without a browser or a
// prompt when Conditional Access is already satisfied; otherwise the caller
// falls back to a browser login.
package wam

import "errors"

var (
	// ErrUnsupported means there is no Web Account Manager (not Windows).
	ErrUnsupported = errors.New("the Windows web account manager is not available on this system")
	// ErrInteractionRequired means Windows cannot provide a token without
	// the user: the device is not joined to Entra ID, nobody is signed in
	// with a work account, or Conditional Access wants a prompt.
	ErrInteractionRequired = errors.New("the user needs to sign in to Windows")
)

// AccountProvider is the Web Account Manager provider for Entra ID work and
// school accounts.
const AccountProvider = "https://login.microsoft.com"
