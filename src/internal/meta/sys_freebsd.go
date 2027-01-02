package meta

import (
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

var errNoAttr = unix.ENOATTR

// Supports is this platform's row of the table in doc/design.eml 15.1.
var Supports = Capabilities{Metadata: true, Xattrs: true, Holes: true, Fifos: true, Devices: true}

func statInfo(st *syscall.Stat_t) Info {
	return Info{
		Dev: st.Dev, Ino: st.Ino, Nlink: st.Nlink,
		UID: st.Uid, GID: st.Gid,
		Major: freebsdMajor(st.Rdev), Minor: freebsdMinor(st.Rdev),
		ATimeNanos: st.Atimespec.Nano(), MTimeNanos: st.Mtimespec.Nano(),
		Blocks: st.Blocks, OK: true, HasID: true,
	}
}

// mkfifoat is system call 497 on FreeBSD. x/sys has the number but no
// wrapper.
func mkfifoat(dirfd int, name string, mode uint32) error {
	p, err := unix.BytePtrFromString(name)
	if err != nil {
		return err
	}
	_, _, errno := unix.Syscall(unix.SYS_MKFIFOAT, uintptr(dirfd), uintptr(unsafe.Pointer(p)), uintptr(mode))
	runtime.KeepAlive(p)
	if errno != 0 {
		return errno
	}
	return nil
}

func mknodat(dirfd int, name string, mode uint32, dev uint64) error {
	return unix.Mknodat(dirfd, name, mode, dev)
}

// kernelDev is the part of dev that mknodat keeps. dev_t is 64 bits, and the
// system call gets all of it. The codec of freebsd_dev.go holds every pair of
// 32-bit numbers, so deviceHeld refuses none.
func kernelDev(dev uint64) uint64 { return dev }

// The device number codec of this platform, for Mknod, deviceHeld and
// statInfo. It is that of FreeBSD 12 and later (freebsd_dev.go), not that of
// x/sys.
func mkdev(major, minor uint32) uint64 { return freebsdMakedev(major, minor) }
func devMajor(dev uint64) uint32       { return freebsdMajor(dev) }
func devMinor(dev uint64) uint32       { return freebsdMinor(dev) }
