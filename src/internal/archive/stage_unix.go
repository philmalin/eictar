//go:build linux || darwin || freebsd || netbsd || openbsd

package archive

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/philmalin/eictar/src/internal/format"
	"github.com/philmalin/eictar/src/internal/fsutil"
	"github.com/philmalin/eictar/src/internal/meta"
)

// geteuid is the user that the extraction runs as. The tests replace it.
var geteuid = os.Geteuid

// stageTries is how often makeStage tries a new random name.
const stageTries = 16

// A symbolic link, a pipe and a device node cannot be opened to set their
// metadata through a descriptor. The calls that set it name the node in a
// directory, and another user who owns that directory can replace the node
// between the creation and such a call: with a hard link to a file that the
// user cannot change, for example. Then the owner, the mode or the times of
// that file are set (doc/design.eml 7.7, and doc/Security_Audit_Pass_2.eml,
// finding 14).
//
// So the node is made in a private directory, a new directory of mode 0700
// in the directory of the node. Its owner, mode and times are set there, by
// the descriptor of the private directory, and then the node is renamed to
// its place. Only the extraction can change the entries of that directory,
// also after another user renames the directory itself, because each call
// goes through the descriptor.

// stage is a private directory.
type stage struct {
	parent *os.File // the directory that holds it
	dir    *os.File // the private directory
	name   string   // its name in parent
}

// makeStage makes a private directory in parent for the node base. It
// refuses a directory that is not owned by the user that runs the extraction,
// or that others can use (a mode with a bit in 0077). Another user can rename
// the new directory, and put one of their own at its name. But they cannot
// make one that this user owns, and (as the owner) one that only this user can
// write: a directory that this user owns and that others can write is one that
// they cannot have made. This holds for root and for any other user, so the
// check protects a run that is not root too.
func makeStage(parent *os.File, base string) (*stage, error) {
	var name string
	for range stageTries {
		tmp, err := tempName(base)
		if err != nil {
			return nil, err
		}
		name = tmp
		err = mkdirAt(parent, name, 0o700)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EEXIST) {
			return nil, fmt.Errorf("making a private directory: %w", err)
		}
		name = ""
	}
	if name == "" {
		return nil, fmt.Errorf("making a private directory: no free name")
	}
	dir, err := openDirAt(parent, name)
	if err != nil {
		unlinkAt(parent, name, true)
		return nil, fmt.Errorf("opening the private directory: %w", err)
	}
	fi, err := dir.Stat()
	if err != nil {
		dir.Close()
		unlinkAt(parent, name, true)
		return nil, fmt.Errorf("checking the private directory: %w", err)
	}
	if info := meta.Stat(fi); !info.OK || info.UID != uint32(geteuid()) {
		// What is at the name is not what was made. rmdir takes away only an
		// empty directory.
		dir.Close()
		unlinkAt(parent, name, true)
		return nil, fmt.Errorf("%w: the private directory %q is not owned by this user", fsutil.ErrUnsafePath, name)
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		dir.Close()
		unlinkAt(parent, name, true)
		return nil, fmt.Errorf("%w: the private directory %q has mode %04o (group or other access, for example from a parent default ACL or a swap)", fsutil.ErrUnsafePath, name, perm)
	}
	return &stage{parent: parent, dir: dir, name: name}, nil
}

// remove removes the private directory, which is empty, and closes it. An
// error is not reported: if the directory was renamed by another user, this
// name is not ours any more, and the call fails or removes an empty
// directory of theirs; if it fails for another reason, an empty directory
// stays behind, and the node is in place all the same.
func (s *stage) remove() {
	unlinkAt(s.parent, s.name, true)
	s.dir.Close()
}

// placeNode makes the node of m, with create in a private directory, gives it
// the owner, the mode and the times of m there, and renames it to its place.
// It does what the owner, mode and time rules of a node ask, as the other
// members: x.mode, applyOwner and x.atime. A link has no mode of its own, and
// on a platform that cannot set the times of a link, it keeps the time of its
// creation.
func (x *extraction) placeNode(m *format.Member, link bool, create func(dir *os.File, base string) error) (bool, error) {
	// A platform that cannot make this type of node safely skips it at
	// once: a private directory would change the times of the parent
	// directory for nothing.
	if (m.Type == format.TypeFIFO && !meta.Supports.Fifos) ||
		((m.Type == format.TypeCharDev || m.Type == format.TypeBlockDev) && !meta.Supports.Devices) {
		return false, skipUnsafe(m)
	}
	parent, base, err := x.parent(m)
	if err != nil {
		return false, err
	}
	defer parent.Close()
	s, err := makeStage(parent.file(), base)
	if err != nil {
		return false, fmt.Errorf("creating %s: %w", m.Path, err)
	}
	placed := false
	defer func() {
		if !placed {
			unlinkAt(s.dir, base, false)
		}
		s.remove()
	}()

	if err := create(s.dir, base); err != nil {
		switch {
		case errors.Is(err, meta.ErrUnsupported):
			// Only a call on a directory descriptor is safe from a planted
			// link, and this platform has none for this node type
			// (doc/design.eml 15.1).
			return false, skipUnsafe(m)
		case link:
			return false, unsafeOrRaw(x.root, m, err)
		}
		return false, fmt.Errorf("creating %s: %w", m.Path, err)
	}
	if err := x.applyOwner(m, func(uid, gid int) error { return lchownAt(s.dir, base, uint32(uid), uint32(gid)) }); err != nil {
		return false, err
	}
	if !link {
		if err := chmodAt(s.dir, base, meta.UnixMode(x.mode(m))); err != nil {
			return false, fmt.Errorf("setting mode of %s: %w", m.Path, err)
		}
	}
	if err := setLinkTimes(s.dir, base, x.atime(m), m.MTimeNanos); err != nil && !(link && errors.Is(err, meta.ErrUnsupported)) {
		return false, fmt.Errorf("setting times of %s: %w", m.Path, err)
	}

	if b, ok := x.root.(beneath); ok {
		b.forget(m.Path)
	}
	if err := renameAt(s.dir, base, parent.file(), base); err != nil {
		return false, fmt.Errorf("renaming %s into place: %w", m.Path, err)
	}
	placed = true
	return false, nil
}

// placeSymlink recreates a link, target verbatim, and restores the link's own
// owner and times without touching what it points at.
func (x *extraction) placeSymlink(m *format.Member) (bool, error) {
	return x.placeNode(m, true, func(dir *os.File, base string) error {
		return symlinkAt(dir, filepath.FromSlash(m.LinkTarget), base)
	})
}

// skipUnsafe is the notice for a node that this platform cannot make safely
// (doc/design.eml 15.1).
func skipUnsafe(m *format.Member) error {
	return &errSkipped{reason: fmt.Sprintf("%s: a %s cannot be created safely on this platform; skipped", m.Path, m.Type)}
}
