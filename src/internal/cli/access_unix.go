//go:build unix

package cli

import (
	"fmt"
	"os"
	"strings"
	"syscall"
)

// checkConfigOwner refuses a configuration file that another user owns, or
// that the group or other users can write (doc/design.eml 11.4). root may own
// it, for a file that an administrator installs.
func checkConfigOwner(_ *os.File, fi os.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	if uid := int(st.Uid); uid != os.Geteuid() && uid != 0 {
		return fmt.Errorf("it is owned by uid %d, not by you; refusing to use it", st.Uid)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("the group or other users can write it (mode %04o); refusing to use it", fi.Mode().Perm())
	}
	return nil
}

// passphraseFileExposure gives the warning for the passphrase file f, at
// path, or "". Other users must not read it (doc/Security_Audit.eml, finding
// 8). They must not write it either, and its owner must be you or root, as
// for the configuration file: a user who can change the file can put a
// passphrase of their own in it, and then read each archive that it
// encrypts (doc/Security_Audit_Pass_2.eml, finding 32).
func passphraseFileExposure(f *os.File, path string) string {
	fi, err := f.Stat()
	if err != nil {
		return ""
	}
	return passphraseExposure(fi, path)
}

func passphraseExposure(fi os.FileInfo, path string) string {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		if uid := int(st.Uid); uid != os.Geteuid() && uid != 0 {
			return fmt.Sprintf("%s is owned by uid %d, not by you or root; that user can put a passphrase of their own in it", path, st.Uid)
		}
	}
	perm := fi.Mode().Perm()
	var can []string
	if perm&0o044 != 0 {
		can = append(can, "read")
	}
	if perm&0o022 != 0 {
		can = append(can, "written")
	}
	if len(can) == 0 {
		return ""
	}
	return fmt.Sprintf("%s can be %s by other users (mode %04o); chmod 600 it", path, strings.Join(can, " and "), perm)
}
