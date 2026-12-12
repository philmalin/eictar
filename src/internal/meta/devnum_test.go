//go:build linux || darwin || freebsd || netbsd || openbsd

package meta

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"
)

// TestDeviceHeld: the edge pairs of the platform. Linux and NetBSD hold a
// 12-bit major and a 20-bit minor, OpenBSD an 8-bit major and a 24-bit minor.
// FreeBSD holds every pair of 32-bit numbers.
func TestDeviceHeld(t *testing.T) {
	type pair struct {
		major, minor uint32
		held         bool
	}
	var cases []pair
	switch runtime.GOOS {
	case "linux", "netbsd":
		cases = []pair{
			{0xfff, 0xfffff, true}, {0, 0, true}, {1, 3, true},
			{0x1000, 1, false}, {4097, 1, false}, {1, 0x100000, false}, {1, 1048579, false},
		}
	case "openbsd":
		cases = []pair{
			{0xff, 0xffffff, true}, {0, 0, true}, {1, 3, true},
			{0x100, 1, false}, {1, 0x1000000, false},
		}
	case "freebsd":
		cases = []pair{
			{0xffffffff, 0xffffffff, true}, {0x100, 0x100, true},
			{0xff, 0xff, true}, {0, 0, true}, {1, 3, true},
		}
	default:
		t.Skip("no mknodat")
	}
	for _, c := range cases {
		if got := deviceHeld(mkdev(c.major, c.minor), c.major, c.minor); got != c.held {
			t.Errorf("deviceHeld(%#x,%#x) = %v, want %v", c.major, c.minor, got, c.held)
		}
	}
}

// TestMknodRefusesLargeNumbers: the check runs before the system call, so no
// root is needed, and no node is made.
func TestMknodRefusesLargeNumbers(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "openbsd" {
		t.Skip("the system call cuts the number only here")
	}
	d := t.TempDir()
	dir, err := os.Open(d)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	// Linux holds a 12-bit major and a 20-bit minor. OpenBSD holds an 8-bit
	// major and a 24-bit minor, so 1,1048579 is held there.
	pairs := [][2]uint32{{4097, 1}, {1, 1048579}}
	if runtime.GOOS == "openbsd" {
		pairs = [][2]uint32{{0x100, 1}, {1, 0x1000000}}
	}
	for _, p := range pairs {
		major, minor := p[0], p[1]
		want := fmt.Sprintf("device %d,%d cannot be made", major, minor)
		err := Mknod(dir, "n", true, 0o600, major, minor)
		if err == nil || !strings.Contains(err.Error(), want) ||
			!strings.Contains(err.Error(), "too large") {
			t.Errorf("Mknod(%d,%d) = %v, want an error with %q",
				major, minor, err, want)
		}
		if _, err := os.Lstat(d + "/n"); err == nil {
			t.Errorf("Mknod(%d,%d) made a node", major, minor)
		}
	}
}

// TestFreeBSDCodec: the codec of FreeBSD 12 and later. It runs on every
// platform. The known values come from the formulas of sys/types.h.
func TestFreeBSDCodec(t *testing.T) {
	known := []struct {
		major, minor uint32
		dev          uint64
	}{
		{0, 0, 0},
		{1, 3, 0x103},
		{0xff, 0xff, 0xffff},
		{0x100, 0, 0x100_0000_0000},
		{0, 0x100, 0x1_0000_0000},
		{0x100, 0x100, 0x101_0000_0000},
		{0xffffffff, 0xffffffff, 0xffffffff_ffffffff},
	}
	for _, k := range known {
		if got := freebsdMakedev(k.major, k.minor); got != k.dev {
			t.Errorf("makedev(%#x,%#x) = %#x, want %#x", k.major, k.minor, got, k.dev)
		}
	}
	edges := []uint32{0, 1, 0xff, 0x100, 0xff00, 0xffff, 0x10000, 0xffffff, 0x1000000, 0xfffffffe, 0xffffffff}
	for _, a := range edges {
		for _, b := range edges {
			d := freebsdMakedev(a, b)
			if freebsdMajor(d) != a || freebsdMinor(d) != b {
				t.Errorf("%#x,%#x gives %#x, which decodes to %#x,%#x", a, b, d, freebsdMajor(d), freebsdMinor(d))
			}
		}
	}
}
