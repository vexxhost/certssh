//go:build windows

package config

import (
	"fmt"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Rights that let someone change a file, or replace it in its directory.
const changeRights = 0x2 | // FILE_WRITE_DATA / FILE_ADD_FILE
	0x4 | // FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
	0x40 | // FILE_DELETE_CHILD
	windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER |
	windows.GENERIC_WRITE | windows.GENERIC_ALL

// checkSystemFile refuses a machine-wide file, or a directory holding it,
// that someone other than SYSTEM, Administrators or TrustedInstaller owns
// or can change. Users may create files under %ProgramData% by default, so
// without this check one user could configure certssh for everyone.
func checkSystemFile(path string) error {
	for _, p := range []string{path, filepath.Dir(path)} {
		if err := checkAdminOnly(p); err != nil {
			return err
		}
	}
	return nil
}

func checkAdminOnly(path string) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("reading the permissions of %s: %w", path, err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	if !privileged(owner) {
		return fmt.Errorf("%s is owned by %s, not an administrator", path, account(owner))
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if dacl == nil {
		return fmt.Errorf("%s has no access control list, so anyone can change it", path)
	}
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return err
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE ||
			ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 ||
			uint32(ace.Mask)&changeRights == 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)) //nolint:gosec // SID follows the ACE header
		if !privileged(sid) {
			return fmt.Errorf("%s can be changed by %s", path, account(sid))
		}
	}
	return nil
}

var privilegedSIDs = []string{
	"S-1-5-18",     // LocalSystem
	"S-1-5-32-544", // Administrators
	"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", // TrustedInstaller
}

func privileged(sid *windows.SID) bool {
	s := sid.String()
	for _, p := range privilegedSIDs {
		if s == p {
			return true
		}
	}
	return false
}

func account(sid *windows.SID) string {
	if name, domain, _, err := sid.LookupAccount(""); err == nil {
		if domain != "" {
			return domain + `\` + name
		}
		return name
	}
	return sid.String()
}
