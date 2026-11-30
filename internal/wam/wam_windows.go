//go:build windows

package wam

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	combase                       = windows.NewLazySystemDLL("combase.dll")
	procRoInitialize              = combase.NewProc("RoInitialize")
	procRoGetActivationFactory    = combase.NewProc("RoGetActivationFactory")
	procWindowsCreateString       = combase.NewProc("WindowsCreateString")
	procWindowsDeleteString       = combase.NewProc("WindowsDeleteString")
	procWindowsGetStringRawBuffer = combase.NewProc("WindowsGetStringRawBuffer")
)

// Interface IDs from windows.security.authentication.web.core.idl in the
// Windows SDK, and IAsyncInfo from asyncinfo.idl.
var (
	iidCoreManagerStatics  = windows.GUID{Data1: 0x6ACA7C92, Data2: 0xA581, Data3: 0x4479, Data4: [8]byte{0x9C, 0x10, 0x75, 0x2E, 0xFF, 0x44, 0xFD, 0x34}}
	iidTokenRequestFactory = windows.GUID{Data1: 0x6CF2141C, Data2: 0x0FF0, Data3: 0x4C67, Data4: [8]byte{0xB8, 0x4F, 0x99, 0xDD, 0xBE, 0x4A, 0x72, 0xC9}}
	iidAsyncInfo           = windows.GUID{Data1: 0x00000036, Data4: [8]byte{0xC0, 0, 0, 0, 0, 0, 0, 0x46}}
)

// Vtable slots. IUnknown takes 0-2 and IInspectable 3-5.
const (
	slotQueryInterface = 0
	slotRelease        = 2

	// IWebAuthenticationCoreManagerStatics
	slotGetTokenSilentlyAsync                 = 6
	slotFindAccountProviderWithAuthorityAsync = 12
	// IWebTokenRequestFactory
	slotCreate = 6
	// IWebTokenRequest
	slotRequestProperties = 10
	// IMap<HSTRING, HSTRING>
	slotMapInsert = 10
	// IAsyncInfo
	slotAsyncStatus    = 7
	slotAsyncErrorCode = 8
	slotAsyncCancel    = 9
	// IAsyncOperation<T>
	slotGetResults = 8
	// IWebTokenRequestResult
	slotResponseData   = 6
	slotResponseStatus = 7
	slotResponseError  = 8
	// IVectorView<T>
	slotVectorGetAt = 6
	slotVectorSize  = 7
	// IWebTokenResponse
	slotResponseToken = 6
	// IWebProviderError
	slotErrorCode    = 6
	slotErrorMessage = 7
)

// WebTokenRequestStatus values.
const (
	statusSuccess       = 0
	statusProviderError = 5
)

type object struct{ p unsafe.Pointer }

func (o object) call(slot int, args ...uintptr) error {
	vtbl := *(*unsafe.Pointer)(o.p)
	fn := *(*uintptr)(unsafe.Add(vtbl, uintptr(slot)*unsafe.Sizeof(uintptr(0))))
	r, _, _ := syscall.SyscallN(fn, append([]uintptr{uintptr(o.p)}, args...)...)
	if int32(r) < 0 { //nolint:gosec // HRESULT
		return fmt.Errorf("HRESULT %#x", uint32(r)) //nolint:gosec // HRESULT
	}
	return nil
}

func (o object) release() {
	if o.p != nil {
		_ = o.call(slotRelease)
	}
}

// out calls a method whose last parameter receives an interface pointer.
func (o object) out(slot int, args ...uintptr) (object, error) {
	var p unsafe.Pointer
	if err := o.call(slot, append(args, uintptr(unsafe.Pointer(&p)))...); err != nil { //nolint:gosec // COM out parameter
		return object{}, err
	}
	if p == nil {
		return object{}, errors.New("no object returned")
	}
	return object{p}, nil
}

type hstring uintptr

func newHString(s string) (hstring, error) {
	u, err := windows.UTF16FromString(s)
	if err != nil {
		return 0, err
	}
	var h hstring
	r, _, _ := procWindowsCreateString.Call(uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)-1), uintptr(unsafe.Pointer(&h))) //nolint:gosec // Win32 API
	if int32(r) < 0 {                                                                                                       //nolint:gosec // HRESULT
		return 0, fmt.Errorf("WindowsCreateString: HRESULT %#x", uint32(r)) //nolint:gosec // HRESULT
	}
	return h, nil
}

func (h hstring) free() {
	if h != 0 {
		_, _, _ = procWindowsDeleteString.Call(uintptr(h))
	}
}

func (h hstring) String() string {
	if h == 0 {
		return ""
	}
	var n uint32
	p, _, _ := procWindowsGetStringRawBuffer.Call(uintptr(h), uintptr(unsafe.Pointer(&n))) //nolint:gosec // Win32 API
	if p == 0 || n == 0 {
		return ""
	}
	// The buffer belongs to the HSTRING, outside Go's heap.
	buf := *(*unsafe.Pointer)(unsafe.Pointer(&p))                 //nolint:gosec // see above
	return windows.UTF16ToString(unsafe.Slice((*uint16)(buf), n)) //nolint:gosec // see above
}

// hstrings keeps the HSTRINGs a call needs and frees them together.
type hstrings []hstring

func (s *hstrings) add(v string) (uintptr, error) {
	h, err := newHString(v)
	if err != nil {
		return 0, err
	}
	*s = append(*s, h)
	return uintptr(h), nil
}

func (s hstrings) free() {
	for _, h := range s {
		h.free()
	}
}

func activationFactory(class string, iid *windows.GUID) (object, error) {
	h, err := newHString(class)
	if err != nil {
		return object{}, err
	}
	defer h.free()
	var p unsafe.Pointer
	r, _, _ := procRoGetActivationFactory.Call(uintptr(h), uintptr(unsafe.Pointer(iid)), uintptr(unsafe.Pointer(&p))) //nolint:gosec // Win32 API
	if int32(r) < 0 || p == nil {                                                                                     //nolint:gosec // HRESULT
		return object{}, fmt.Errorf("activating %s: HRESULT %#x", class, uint32(r)) //nolint:gosec // HRESULT
	}
	return object{p}, nil
}

// await waits for an IAsyncOperation<T> and returns its result.
func await(ctx context.Context, op object) (object, error) {
	info, err := op.out(slotQueryInterface, uintptr(unsafe.Pointer(&iidAsyncInfo))) //nolint:gosec // COM call
	if err != nil {
		return object{}, err
	}
	defer info.release()
	for {
		var status uint32
		if err := info.call(slotAsyncStatus, uintptr(unsafe.Pointer(&status))); err != nil { //nolint:gosec // COM call
			return object{}, err
		}
		switch status {
		case 0: // Started
			select {
			case <-ctx.Done():
				_ = info.call(slotAsyncCancel)
				return object{}, ctx.Err()
			case <-time.After(10 * time.Millisecond):
			}
			continue
		case 1: // Completed
			return op.out(slotGetResults)
		case 2: // Canceled
			return object{}, errors.New("cancelled")
		default: // Error
			var code int32
			_ = info.call(slotAsyncErrorCode, uintptr(unsafe.Pointer(&code))) //nolint:gosec // COM call
			return object{}, fmt.Errorf("HRESULT %#x", uint32(code))          //nolint:gosec // HRESULT
		}
	}
}

// Token asks Windows, without showing anything, for an access token for
// scope on behalf of clientID, from the Entra ID account the user signed in
// to Windows with.
func Token(ctx context.Context, tenant, clientID, scope string) (string, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// RPC_E_CHANGED_MODE means the thread already has an apartment, which
	// works as well.
	if r, _, _ := procRoInitialize.Call(1); int32(r) < 0 && uint32(r) != 0x80010106 { //nolint:gosec // RO_INIT_MULTITHREADED; HRESULT
		return "", fmt.Errorf("RoInitialize: HRESULT %#x", uint32(r)) //nolint:gosec // HRESULT
	}

	var hs hstrings
	defer hs.free()
	authority := "https://login.microsoftonline.com/" + tenant

	mgr, err := activationFactory("Windows.Security.Authentication.Web.Core.WebAuthenticationCoreManager", &iidCoreManagerStatics)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrUnsupported, err)
	}
	defer mgr.release()
	providerID, err := hs.add(AccountProvider)
	if err != nil {
		return "", err
	}
	authorityH, err := hs.add(authority)
	if err != nil {
		return "", err
	}
	findOp, err := mgr.out(slotFindAccountProviderWithAuthorityAsync, providerID, authorityH)
	if err != nil {
		return "", fmt.Errorf("finding the Entra ID account provider: %w", err)
	}
	defer findOp.release()
	provider, err := await(ctx, findOp)
	if err != nil {
		return "", fmt.Errorf("%w: no Entra ID account provider (%w)", ErrInteractionRequired, err)
	}
	defer provider.release()

	factory, err := activationFactory("Windows.Security.Authentication.Web.Core.WebTokenRequest", &iidTokenRequestFactory)
	if err != nil {
		return "", err
	}
	defer factory.release()
	scopeH, err := hs.add(scope)
	if err != nil {
		return "", err
	}
	clientH, err := hs.add(clientID)
	if err != nil {
		return "", err
	}
	req, err := factory.out(slotCreate, uintptr(provider.p), scopeH, clientH)
	if err != nil {
		return "", fmt.Errorf("creating the token request: %w", err)
	}
	defer req.release()
	props, err := req.out(slotRequestProperties)
	if err != nil {
		return "", err
	}
	defer props.release()
	// wam_compat 2.0 asks the Entra plugin for v2.0 endpoint behaviour:
	// scopes such as api://app/scope, and v2 tokens.
	for _, kv := range [][2]string{{"wam_compat", "2.0"}, {"authority", authority}} {
		k, err := hs.add(kv[0])
		if err != nil {
			return "", err
		}
		v, err := hs.add(kv[1])
		if err != nil {
			return "", err
		}
		var replaced uint8
		if err := props.call(slotMapInsert, k, v, uintptr(unsafe.Pointer(&replaced))); err != nil { //nolint:gosec // COM call
			return "", fmt.Errorf("setting %s: %w", kv[0], err)
		}
	}

	tokenOp, err := mgr.out(slotGetTokenSilentlyAsync, uintptr(req.p))
	if err != nil {
		return "", fmt.Errorf("requesting a token: %w", err)
	}
	defer tokenOp.release()
	result, err := await(ctx, tokenOp)
	if err != nil {
		return "", fmt.Errorf("requesting a token: %w", err)
	}
	defer result.release()
	var status uint32
	if err := result.call(slotResponseStatus, uintptr(unsafe.Pointer(&status))); err != nil { //nolint:gosec // COM call
		return "", err
	}
	switch status {
	case statusSuccess:
		return firstToken(result)
	case statusProviderError:
		return "", fmt.Errorf("%w: %s", ErrInteractionRequired, providerError(result))
	default: // UserCancel, AccountSwitch, UserInteractionRequired, AccountProviderNotAvailable
		return "", fmt.Errorf("%w (status %d)", ErrInteractionRequired, status)
	}
}

func firstToken(result object) (string, error) {
	data, err := result.out(slotResponseData)
	if err != nil {
		return "", err
	}
	defer data.release()
	var n uint32
	if err := data.call(slotVectorSize, uintptr(unsafe.Pointer(&n))); err != nil || n == 0 { //nolint:gosec // COM call
		return "", errors.New("no token from Windows")
	}
	resp, err := data.out(slotVectorGetAt, 0)
	if err != nil {
		return "", err
	}
	defer resp.release()
	var tok hstring
	if err := resp.call(slotResponseToken, uintptr(unsafe.Pointer(&tok))); err != nil { //nolint:gosec // COM call
		return "", err
	}
	defer tok.free()
	if t := tok.String(); t != "" {
		return t, nil
	}
	return "", errors.New("empty token from Windows")
}

func providerError(result object) string {
	perr, err := result.out(slotResponseError)
	if err != nil {
		return "provider error"
	}
	defer perr.release()
	var code uint32
	_ = perr.call(slotErrorCode, uintptr(unsafe.Pointer(&code))) //nolint:gosec // COM call
	var msg hstring
	_ = perr.call(slotErrorMessage, uintptr(unsafe.Pointer(&msg))) //nolint:gosec // COM call
	defer msg.free()
	return fmt.Sprintf("%s (%#x)", msg.String(), code)
}
