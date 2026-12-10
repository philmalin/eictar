//go:build !(linux || darwin || freebsd || netbsd || openbsd)

package meta

import "os"

// The private directory of an extraction (stage_unix.go in package archive,
// doc/design.eml 7.7) exists only on the UNIX-like platforms. Elsewhere
// these calls report ErrUnsupported, and extraction makes no use of them.

func Symlink(*os.File, string, string) error { return ErrUnsupported }

func Mkdirat(*os.File, string, uint32) error { return ErrUnsupported }

func OpenDirNoFollow(*os.File, string) (*os.File, error) { return nil, ErrUnsupported }

func Chmodat(*os.File, string, uint32) error { return ErrUnsupported }

func Renameat(*os.File, string, *os.File, string) error { return ErrUnsupported }

func Unlinkat(*os.File, string, bool) error { return ErrUnsupported }
