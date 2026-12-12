package meta

// The device number codec of FreeBSD 12 and later (sys/types.h). dev_t is 64
// bits. Bits 0 to 7 and 16 to 31 of the minor stay in place, and bits 8 to 15
// of the minor go to bits 32 to 39. Bits 0 to 7 of the major go to bits 8 to
// 15, and bits 8 to 31 of the major go to bits 40 to 63. Thus every pair of
// 32-bit numbers has its own dev_t. x/sys has the layout of FreeBSD 11 and
// earlier (major<<8|minor). The two layouts differ for a major above 0xff
// and for a minor with bits 8 to 15 set. A minor such as 0x10000 is the same
// in both. This file has no build constraint, so that the tests of the codec
// run on every platform.

// freebsdMakedev is makedev() of FreeBSD.
func freebsdMakedev(major, minor uint32) uint64 {
	x, y := uint64(major), uint64(minor)
	return ((x & 0xffffff00) << 32) | ((x & 0xff) << 8) |
		((y & 0xff00) << 24) | (y & 0xffff00ff)
}

// freebsdMajor is major() of FreeBSD.
func freebsdMajor(dev uint64) uint32 {
	return uint32(((dev >> 32) & 0xffffff00) | ((dev >> 8) & 0xff))
}

// freebsdMinor is minor() of FreeBSD.
func freebsdMinor(dev uint64) uint32 {
	return uint32(((dev >> 24) & 0xff00) | (dev & 0xffff00ff))
}
