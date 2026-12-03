//go:build !windows

package meta

// KeepAccess does nothing: on these systems, the mode and the owner give the
// access, and the callers keep them. IsReparsePoint has no version here:
// only the Windows code of archive calls it.
func KeepAccess(interface{ Fd() uintptr }, string, bool) error { return nil }
