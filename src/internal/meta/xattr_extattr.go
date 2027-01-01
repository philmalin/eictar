//go:build freebsd || netbsd

package meta

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// FreeBSD and NetBSD keep extended attributes in two namespaces, user and
// system. The names are recorded as user.NAME and system.NAME, which is how
// Linux spells them too (doc/design.eml 15.1).
//
// This calls the extattr system calls directly. The xattr wrappers of x/sys
// v0.48 for these platforms return the raw list format - a length byte, then
// the name, with no namespace - where Linux returns NUL-separated full names,
// and their per-namespace list functions return nil where the call failed.

var namespaces = [...]struct {
	id     int
	prefix string
}{
	{unix.EXTATTR_NAMESPACE_USER, "user."},
	{unix.EXTATTR_NAMESPACE_SYSTEM, "system."},
}

// ReadXattrs returns every extended attribute of path that this process may
// read. It does not follow a final symbolic link unless follow is true.
func ReadXattrs(path string, follow bool) (map[string][]byte, error) {
	list, get := unix.ExtattrListLink, unix.ExtattrGetLink
	if follow {
		list, get = unix.ExtattrListFile, unix.ExtattrGetFile
	}
	return readXattrs(path,
		func(ns int, buf []byte) (int, error) {
			if len(buf) == 0 {
				return list(path, ns, 0, 0)
			}
			n, err := list(path, ns, uintptr(unsafe.Pointer(&buf[0])), len(buf))
			runtime.KeepAlive(buf)
			return n, err
		},
		func(ns int, name string, buf []byte) (int, error) {
			if len(buf) == 0 {
				return get(path, ns, name, 0, 0)
			}
			n, err := get(path, ns, name, uintptr(unsafe.Pointer(&buf[0])), len(buf))
			runtime.KeepAlive(buf)
			return n, err
		})
}

// ReadXattrsFile returns every extended attribute of an open file or
// directory that this process may read. Working on the descriptor, not a
// path, reads the attributes of the file that the walk opened, whatever the
// path names by now (doc/Security_Audit.eml, finding 11). where names the file
// in an error.
func ReadXattrsFile(f *os.File, where string) (map[string][]byte, error) {
	fd := int(f.Fd())
	defer runtime.KeepAlive(f)
	return readXattrs(where,
		func(ns int, buf []byte) (int, error) {
			if len(buf) == 0 {
				return unix.ExtattrListFd(fd, ns, 0, 0)
			}
			n, err := unix.ExtattrListFd(fd, ns, uintptr(unsafe.Pointer(&buf[0])), len(buf))
			runtime.KeepAlive(buf)
			return n, err
		},
		func(ns int, name string, buf []byte) (int, error) {
			if len(buf) == 0 {
				return unix.ExtattrGetFd(fd, ns, name, 0, 0)
			}
			n, err := unix.ExtattrGetFd(fd, ns, name, uintptr(unsafe.Pointer(&buf[0])), len(buf))
			runtime.KeepAlive(buf)
			return n, err
		})
}

func readXattrs(path string, list func(ns int, buf []byte) (int, error),
	get func(ns int, name string, buf []byte) (int, error)) (map[string][]byte, error) {
	var out map[string][]byte
	for _, ns := range namespaces {
		raw, err := growRead(func(buf []byte) (int, error) { return list(ns.id, buf) })
		if err != nil {
			// The system namespace needs privilege to read, and a
			// filesystem can have no extended attributes at all.
			if isUnsupported(err) || (ns.id == unix.EXTATTR_NAMESPACE_SYSTEM && errors.Is(err, unix.EPERM)) {
				continue
			}
			return nil, fmt.Errorf("listing extended attributes of %s: %w", path, err)
		}
		for len(raw) > 0 {
			n := int(raw[0])
			if 1+n > len(raw) {
				return nil, fmt.Errorf("listing extended attributes of %s: a malformed list", path)
			}
			name := string(raw[1 : 1+n])
			raw = raw[1+n:]

			value, err := growRead(func(buf []byte) (int, error) { return get(ns.id, name, buf) })
			if err != nil {
				if errors.Is(err, errNoAttr) {
					continue // removed between the list and the read
				}
				return nil, fmt.Errorf("reading extended attribute %s%s of %s: %w", ns.prefix, name, path, err)
			}
			if out == nil {
				out = map[string][]byte{}
			}
			out[ns.prefix+name] = value
		}
	}
	return out, nil
}

// SetXattr sets one attribute on an open file or directory. A name outside
// the user and system namespaces - security.selinux from Linux, or
// com.apple.* from macOS - has no place here, and returns ErrRefused.
func SetXattr(f *os.File, name string, value []byte) error {
	for _, ns := range namespaces {
		attr, ok := cutPrefix(name, ns.prefix)
		if !ok {
			continue
		}
		var err error
		if len(value) == 0 {
			_, err = unix.ExtattrSetFd(int(f.Fd()), ns.id, attr, 0, 0)
		} else {
			_, err = unix.ExtattrSetFd(int(f.Fd()), ns.id, attr, uintptr(unsafe.Pointer(&value[0])), len(value))
			runtime.KeepAlive(value)
		}
		runtime.KeepAlive(f)
		if err != nil {
			if isUnsupported(err) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EINVAL) {
				return fmt.Errorf("setting %s: %w", name, ErrRefused)
			}
			return fmt.Errorf("setting %s: %w", name, err)
		}
		return nil
	}
	return fmt.Errorf("setting %s: %w", name, ErrRefused)
}

func cutPrefix(s, prefix string) (string, bool) {
	if len(s) > len(prefix) && s[:len(prefix)] == prefix {
		return s[len(prefix):], true
	}
	return s, false
}
