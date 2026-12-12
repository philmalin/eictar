//go:build linux || darwin || freebsd || netbsd || openbsd

package meta

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// The metadata code for the UNIX-like platforms (doc/design.eml 15.1). What
// differs between them is in sys_<os>.go (the stat fields, pipes and device
// nodes), xattr_*.go and holes_*.go.

// Stat extracts Info from a FileInfo produced by os.Stat or os.Lstat.
func Stat(fi fs.FileInfo) Info {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return Info{}
	}
	return statInfo(st)
}

// StatPath is Stat for fi, the FileInfo of path. The UNIX-like platforms do
// not need the path. Windows does: its FileInfo holds no file identity.
func StatPath(_ string, fi fs.FileInfo) Info { return Stat(fi) }

// Mkfifo creates a named pipe as name inside the directory dir. dir must have
// come from os.Root, and name must be one path component: together those
// keep the operation inside the extraction root. A platform without mkfifoat
// returns ErrUnsupported: a path-based mkfifo could be redirected by a planted
// link (doc/design.eml 7.6).
func Mkfifo(dir *os.File, name string, mode uint32) error {
	if err := oneComponent(name); err != nil {
		return err
	}
	return mkfifoat(int(dir.Fd()), name, mode&0o7777)
}

// Mknod creates a character or block device as name inside dir. A platform
// without mknodat returns ErrUnsupported, for the reason given at Mkfifo. A
// pair of numbers that the platform cannot hold exactly is refused before the
// system call, with an error that names the numbers.
func Mknod(dir *os.File, name string, char bool, mode, major, minor uint32) error {
	if err := oneComponent(name); err != nil {
		return err
	}
	kind := uint32(unix.S_IFBLK)
	if char {
		kind = unix.S_IFCHR
	}
	dev := mkdev(major, minor)
	if Supports.Devices && !deviceHeld(dev, major, minor) {
		return fmt.Errorf("device %d,%d cannot be made on this system: the numbers are too large", major, minor)
	}
	return mknodat(int(dir.Fd()), name, kind|(mode&0o7777), dev)
}

// deviceHeld tells whether the kernel gets the pair major,minor exactly when
// dev, the encoding of the pair, goes to mknodat. kernelDev (sys_<os>.go)
// gives the part of dev that the system call keeps. The test is that the
// platform's decode (devMajor, devMinor) of that part gives the pair back,
// so that a pair with bits that the encoding or the call drops is refused,
// not made as another device (doc/design.eml 7.7).
func deviceHeld(dev uint64, major, minor uint32) bool {
	kept := kernelDev(dev)
	return devMajor(kept) == major && devMinor(kept) == minor
}

// SetLinkTimes sets the times of a symbolic link itself, not of what it
// points at. os.Chtimes and os.Root.Chtimes follow the link, which silently
// retimes the target; this is the call that does not.
func SetLinkTimes(dir *os.File, name string, atimeNanos, mtimeNanos int64) error {
	if err := oneComponent(name); err != nil {
		return err
	}
	ts := []unix.Timespec{unix.NsecToTimespec(atimeNanos), unix.NsecToTimespec(mtimeNanos)}
	return unix.UtimesNanoAt(int(dir.Fd()), name, ts, unix.AT_SYMLINK_NOFOLLOW)
}

// Lchown changes the owner of name inside dir without following a final
// symbolic link.
func Lchown(dir *os.File, name string, uid, gid uint32) error {
	if err := oneComponent(name); err != nil {
		return err
	}
	return unix.Fchownat(int(dir.Fd()), name, int(uid), int(gid), unix.AT_SYMLINK_NOFOLLOW)
}

// The calls below are for the private directory of an extraction
// (doc/design.eml 7.7): a node is made in a directory that only the
// extraction can change, given its metadata there, and then renamed into
// place. Each call works on the descriptor of a directory, with names of one
// component.

// Symlink makes a symbolic link name to target inside dir.
func Symlink(dir *os.File, target, name string) error {
	if err := oneComponent(name); err != nil {
		return err
	}
	return unix.Symlinkat(target, int(dir.Fd()), name)
}

// Mkdirat makes the directory name inside dir.
func Mkdirat(dir *os.File, name string, mode uint32) error {
	if err := oneComponent(name); err != nil {
		return err
	}
	return unix.Mkdirat(int(dir.Fd()), name, mode&0o7777)
}

// OpenDirNoFollow opens the directory name inside dir, and fails if name is
// a symbolic link or not a directory.
func OpenDirNoFollow(dir *os.File, name string) (*os.File, error) {
	if err := oneComponent(name); err != nil {
		return nil, err
	}
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "openat", Path: name, Err: err}
	}
	return os.NewFile(uintptr(fd), name), nil
}

// Chmodat sets the mode of name inside dir. It follows a symbolic link, so
// the caller uses it where no link can be.
func Chmodat(dir *os.File, name string, mode uint32) error {
	if err := oneComponent(name); err != nil {
		return err
	}
	return unix.Fchmodat(int(dir.Fd()), name, mode&0o7777, 0)
}

// Renameat renames oldName inside oldDir to newName inside newDir, and
// replaces what is at newName.
func Renameat(oldDir *os.File, oldName string, newDir *os.File, newName string) error {
	if err := oneComponent(oldName); err != nil {
		return err
	}
	if err := oneComponent(newName); err != nil {
		return err
	}
	return unix.Renameat(int(oldDir.Fd()), oldName, int(newDir.Fd()), newName)
}

// Unlinkat removes name inside dir: a directory with dirToo, a file or a
// link without it.
func Unlinkat(dir *os.File, name string, dirToo bool) error {
	if err := oneComponent(name); err != nil {
		return err
	}
	flags := 0
	if dirToo {
		flags = unix.AT_REMOVEDIR
	}
	return unix.Unlinkat(int(dir.Fd()), name, flags)
}

// oneComponent refuses anything but a single, ordinary path component. The
// *at calls resolve name against dir, so a slash or a ".." would step out of
// the directory os.Root vouched for.
func oneComponent(name string) error {
	if name == "" || name == "." || name == ".." {
		return fmt.Errorf("meta: %q is not a file name", name)
	}
	for i := 0; i < len(name); i++ {
		if name[i] == '/' || name[i] == 0 {
			return fmt.Errorf("meta: %q is not a single path component", name)
		}
	}
	return nil
}

// growRead calls a size-then-fill style system call, growing the buffer if
// the value grew between the two calls.
func growRead(call func(buf []byte) (int, error)) ([]byte, error) {
	for range 8 {
		size, err := call(nil)
		if err != nil {
			return nil, err
		}
		if size == 0 {
			return nil, nil
		}
		buf := make([]byte, size)
		n, err := call(buf)
		if errors.Is(err, unix.ERANGE) {
			continue // it grew; ask again
		}
		if err != nil {
			return nil, err
		}
		return buf[:n], nil
	}
	return nil, fmt.Errorf("extended attribute kept changing size")
}

func isUnsupported(err error) bool {
	return errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP)
}

// Umask returns the process's file mode creation mask. It sets the mask to
// read it and puts it back, so it must run before other goroutines create
// files: Extract calls it before its workers start.
func Umask() uint32 {
	m := unix.Umask(0)
	unix.Umask(m)
	return uint32(m)
}

// NoBlock is the open flag that keeps an open from waiting. The walk opens a
// file with it: a pipe put in the place of a walked file would otherwise stop
// the open until a writer came. The check after the open refuses the pipe.
const NoBlock = unix.O_NONBLOCK

// OpenNoFollow opens a file for reading, and fails if the last name is a
// symbolic link. The writer uses it for a file that the walk found as a
// regular file, so that a link put there after the walk is not followed
// (doc/design.eml 14.3).
func OpenNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|NoBlock, 0)
}

// MayFollow applies the rule of the Linux fs.protected_symlinks setting to a
// symbolic link: in a directory that everyone can write and that is sticky,
// such as /tmp, a link is followed only when its owner is the caller or the
// owner of the directory. The kernel applies the rule to open(2). The writer
// resolves -f itself, so it applies the rule too (doc/design.eml 9).
func MayFollow(link string, linkInfo fs.FileInfo) bool {
	dir, err := os.Stat(filepath.Dir(link))
	if err != nil {
		return false
	}
	owner, dirOwner := Stat(linkInfo), Stat(dir)
	if !owner.OK || !dirOwner.OK {
		return false
	}
	return mayFollow(dir.Mode(), owner.UID, dirOwner.UID, uint32(os.Geteuid()))
}

// mayFollow is the rule of MayFollow, apart from the filesystem, so that a
// link of another user can be tested without one.
func mayFollow(dirMode fs.FileMode, linkUID, dirUID, euid uint32) bool {
	if dirMode&fs.ModeSticky == 0 || dirMode.Perm()&0o002 == 0 {
		return true
	}
	return linkUID == euid || linkUID == dirUID
}
