//go:build !windows

package meta

import "io/fs"

// IsReparsePoint reports whether fi, from os.Lstat, is a symbolic link. Only
// Windows has the other kinds of reparse point.
func IsReparsePoint(fi fs.FileInfo) bool { return fi.Mode()&fs.ModeSymlink != 0 }

// KeepAccess does nothing: on these systems, the mode and the owner give the
// access, and the callers keep them.
func KeepAccess(interface{ Fd() uintptr }, string, bool) error { return nil }
