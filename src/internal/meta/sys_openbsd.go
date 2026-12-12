package meta

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// Supports is this platform's row of the table in doc/design.eml 15.1.
var Supports = Capabilities{Metadata: true, Fifos: true, Devices: true}

func statInfo(st *syscall.Stat_t) Info {
	rdev := uint64(uint32(st.Rdev))
	return Info{
		Dev: uint64(uint32(st.Dev)), Ino: st.Ino, Nlink: uint64(st.Nlink),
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

// kernelDev is the part of dev that mknodat keeps. dev_t is 32 bits on
// OpenBSD, with an 8-bit major and a 24-bit minor (major() and minor() of
// sys/types.h), and the call passes it as a 32-bit value.
func kernelDev(dev uint64) uint64 { return uint64(uint32(dev)) }

// The device number codec of this platform, for Mknod and deviceHeld.
func mkdev(major, minor uint32) uint64 { return unix.Mkdev(major, minor) }
func devMajor(dev uint64) uint32       { return unix.Major(dev) }
func devMinor(dev uint64) uint32       { return unix.Minor(dev) }
