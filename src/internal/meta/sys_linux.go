package meta

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// errNoAttr is what the platform returns for an attribute that is not there.
var errNoAttr = unix.ENODATA

// Supports is this platform's row of the table in doc/design.eml 15.1.
var Supports = Capabilities{Metadata: true, Xattrs: true, Holes: true, Fifos: true, Devices: true}

func statInfo(st *syscall.Stat_t) Info {
	rdev := uint64(st.Rdev)
	return Info{
		Dev: uint64(st.Dev), Ino: st.Ino, Nlink: uint64(st.Nlink),
		UID: st.Uid, GID: st.Gid,
		Major: unix.Major(rdev), Minor: unix.Minor(rdev),
		ATimeNanos: st.Atim.Nano(), MTimeNanos: st.Mtim.Nano(),
		Blocks: st.Blocks, OK: true, HasID: true,
	}
}

func mkfifoat(dirfd int, name string, mode uint32) error {
	return unix.Mkfifoat(dirfd, name, mode)
}

func mknodat(dirfd int, name string, mode uint32, dev uint64) error {
	return unix.Mknodat(dirfd, name, mode, int(dev))
}

// kernelDev is the part of dev that mknodat keeps. The kernel takes an
// unsigned int and decodes it with new_decode_dev (include/linux/kdev_t.h):
// major is bits 8 to 19, and minor is bits 0 to 7 and 20 to 31. unix.Mkdev
// puts the high bits of the pair above bit 31, and the kernel drops them.
func kernelDev(dev uint64) uint64 { return uint64(uint32(dev)) }

// The device number codec of this platform, for Mknod and deviceHeld.
func mkdev(major, minor uint32) uint64 { return unix.Mkdev(major, minor) }
func devMajor(dev uint64) uint32       { return unix.Major(dev) }
func devMinor(dev uint64) uint32       { return unix.Minor(dev) }
