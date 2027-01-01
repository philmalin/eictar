//go:build !windows

package archive

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
)

// openArchiveFile opens an existing archive. flag is os.O_RDONLY or
// os.O_RDWR.
func openArchiveFile(path string, flag int) (*os.File, error) {
	return os.OpenFile(path, flag, 0)
}

// renameOver renames oldpath to newpath, and replaces the file at newpath,
// which can be open.
func renameOver(oldpath, newpath string) error {
	return os.Rename(oldpath, newpath)
}

// hardLink and removeLink are os.Link and os.Remove. Tests replace them to
// simulate a file system with no hard links or a failed post-link unlink.
var (
	hardLink   = os.Link
	removeLink = os.Remove
)

// hardLinkUnsupported reports whether err means the file system does not
// support hard links (for example FAT or some FUSE mounts).
func hardLinkUnsupported(err error) bool {
	return errors.Is(err, syscall.EPERM) ||
		errors.Is(err, syscall.EOPNOTSUPP) ||
		errors.Is(err, syscall.ENOTSUP) ||
		errors.Is(err, syscall.ENOSYS) ||
		errors.Is(err, syscall.EXDEV)
}

// renameNew renames oldpath to newpath, and fails with an error that matches
// fs.ErrExist when newpath exists. link(2) makes the new name only when it
// is free, in one step that no other process can split; then the old name
// goes. A file system with no hard links (FAT, some FUSE file systems) gets
// a check and a rename, with a short window between them. Other link errors
// (such as ENOSPC or EACCES) are returned directly rather than falling back
// to rename (doc/gemini-review.eml I1).
func renameNew(oldpath, newpath string) error {
	err := hardLink(oldpath, newpath)
	if err == nil {
		// newpath is already committed; failing to remove the temporary link
		// must not make the caller treat the commit as failed.
		_ = removeLink(oldpath)
		return nil
	}
	if errors.Is(err, fs.ErrExist) || !hardLinkUnsupported(err) {
		return err
	}
	if _, err := os.Lstat(newpath); err == nil {
		return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: fs.ErrExist}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return os.Rename(oldpath, newpath)
}
