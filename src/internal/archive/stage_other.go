//go:build !(linux || darwin || freebsd || netbsd || openbsd)

package archive

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"

	"github.com/philmalin/eictar/src/internal/format"
	"github.com/philmalin/eictar/src/internal/meta"
)

// Windows and the other platforms have no call that works on the descriptor
// of a directory for a pipe, a device node or a link, so there is no private
// directory (stage_unix.go). No pipe or device node can be made here
// (meta.ErrUnsupported). A symbolic link is made and given its metadata by
// name, as before; what holds on Windows is in doc/design.eml 7.7.

// placeNode skips the member: a platform of this file makes no node of its
// type safely (doc/design.eml 15.1).
func (x *extraction) placeNode(m *format.Member, _ bool, _ func(dir *os.File, base string) error) (bool, error) {
	return false, &errSkipped{reason: fmt.Sprintf("%s: a %s cannot be created safely on this platform; skipped", m.Path, m.Type)}
}

// placeSymlink recreates a link, target verbatim, and restores the link's own
// owner and times without touching what it points at. The / of the stored
// target becomes \, the separator that Windows resolves.
func (x *extraction) placeSymlink(m *format.Member) (bool, error) {
	if dir := path.Dir(m.Path); dir != "." {
		if err := x.root.MkdirAll(dir, 0o700); err != nil {
			return false, unsafeOrRaw(x.root, m, err)
		}
	}
	if err := x.root.Symlink(filepath.FromSlash(m.LinkTarget), m.Path); err != nil {
		return false, unsafeOrRaw(x.root, m, err)
	}

	if err := x.applyOwner(m, func(uid, gid int) error { return x.root.Lchown(m.Path, uid, gid) }); err != nil {
		return false, err
	}

	// os.Root.Chtimes follows the link and would retime its target. The
	// no-follow call works on the parent directory's descriptor instead.
	dir, base, err := x.parent(m)
	if err != nil {
		return false, err
	}
	defer dir.Close()
	if err := setLinkTimes(dir.file(), base, x.atime(m), m.MTimeNanos); err != nil {
		if errors.Is(err, meta.ErrUnsupported) {
			return false, nil
		}
		return false, fmt.Errorf("setting times of %s: %w", m.Path, err)
	}
	return false, nil
}
