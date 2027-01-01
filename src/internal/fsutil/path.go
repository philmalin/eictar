// Package fsutil holds the path rules shared by the writer and the extractor.
//
// The two are separate on purpose. StorePath decides what a path looks like
// inside an archive, and is applied when writing. IsStoredPath decides
// whether a member path may be extracted, and is applied when reading -
// including to archives this program did not write, which is the case that
// matters. The extractor writes each member through an os.Root of the
// destination, which also refuses a link that leads out of it.
package fsutil

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// ErrUnsafePath means a member path would escape the destination directory.
var ErrUnsafePath = errors.New("unsafe member path")

// RootPath is the member path of the archived tree's own root, used when
// stripping leaves nothing behind (archiving "/" itself, say).
const RootPath = "."

// StorePath converts a filesystem path into the form stored in the index:
// slash-separated, relative, cleaned, with no leading "/" and no leading ".."
// component.
//
// The stripped result reports whether anything was removed, so the caller can
// warn once per run the way tar does ("Removing leading '/' from member
// names") rather than once per file.
//
// This follows tar, zip and pax: an archive holds a portable tree, not a set
// of filesystem locations, so /etc/passwd is stored as etc/passwd and unpacks
// under the destination rather than over the system. Unlike tar, there is no
// option to turn this off; see doc/design.eml 7.
//
// On Windows, the volume name is removed too, as tar does: C:\Users\a.txt
// and \\server\share\a.txt are stored as Users/a.txt and a.txt. On other
// platforms, VolumeName is always empty.
func StorePath(p string) (stored string, stripped bool, err error) {
	if p == "" {
		return "", false, fmt.Errorf("%w: empty path", ErrUnsafePath)
	}
	if v := volumeName(p); v != "" {
		p = p[len(v):]
		stripped = true
	}

	s := path.Clean(filepath.ToSlash(p))

	// Clean has already collapsed interior ".." and repeated separators. What
	// can remain is a leading "/" or a run of leading "../".
	if strings.HasPrefix(s, "/") {
		s = strings.TrimLeft(s, "/")
		stripped = true
	}
	for s == ".." || strings.HasPrefix(s, "../") {
		s = strings.TrimPrefix(strings.TrimPrefix(s, ".."), "/")
		stripped = true
	}

	if s == "" || s == "." {
		// The path named the tree root itself: "/", "..", or ".".
		return RootPath, stripped, nil
	}
	if !IsStoredPath(s) {
		// Unreachable by construction; a belt-and-braces check, because a bug
		// here writes an archive that our own extractor must refuse.
		return "", stripped, fmt.Errorf("%w: %q normalised to %q", ErrUnsafePath, p, s)
	}
	return s, stripped, nil
}

// volumeName is filepath.VolumeName, except for a path that starts with three
// or more separators. Windows reads ///etc as the share etc, but the writer
// treats the path as /etc, as on Unix.
func volumeName(p string) string {
	if len(p) > 2 && os.IsPathSeparator(p[0]) && os.IsPathSeparator(p[1]) && os.IsPathSeparator(p[2]) {
		return ""
	}
	return filepath.VolumeName(p)
}

// IsStoredPath reports whether s is in the canonical stored form: relative,
// slash-separated, and free of "." and ".." components.
func IsStoredPath(s string) bool {
	if s == "" || strings.HasPrefix(s, "/") {
		return false
	}
	if s == RootPath {
		return true
	}
	for part := range strings.SplitSeq(s, "/") {
		switch part {
		case "", ".", "..":
			return false
		}
	}
	return true
}

// WindowsNameProblem says why Windows reads the stored path s as another
// path than the one it names, or returns "". Windows reads \ as a separator,
// and : as the start of a data stream. It removes a dot or a space at the
// end of a name, and it reads some names as a device, with any extension.
// Thus x\.. names the directory that holds x, and f. names f
// (doc/Security_Audit_Pass_2.eml, finding 33). s is in the stored form
// (IsStoredPath). The extractor applies this check on Windows only: on
// other systems, each of these names is an ordinary name.
func WindowsNameProblem(s string) string {
	if s == RootPath {
		return ""
	}
	for part := range strings.SplitSeq(s, "/") {
		switch {
		case strings.ContainsRune(part, '\\'):
			return fmt.Sprintf("Windows reads the \\ in %q as a separator", part)
		case strings.ContainsRune(part, ':'):
			return fmt.Sprintf("Windows reads the : in %q as a drive or a data stream", part)
		case strings.HasSuffix(part, ".") || strings.HasSuffix(part, " "):
			return fmt.Sprintf("Windows removes the dot or space at the end of %q", part)
		case isWindowsDevice(part):
			return fmt.Sprintf("Windows reads %q as a device", part)
		}
	}
	return ""
}

// isWindowsDevice reports whether Windows reads the name part as a device.
// The part before the first dot, with no spaces at its end, is compared
// without case. The list has the names that Microsoft documents, with
// COM0 to COM9, LPT0 to LPT9, CONIN$ and CONOUT$. Windows 11 allows some
// of these names with an extension, but earlier versions do not.
func isWindowsDevice(part string) bool {
	base, _, _ := strings.Cut(part, ".")
	base = strings.TrimRight(base, " ")
	if strings.EqualFold(base, "CON") || strings.EqualFold(base, "PRN") ||
		strings.EqualFold(base, "AUX") || strings.EqualFold(base, "NUL") ||
		strings.EqualFold(base, "CONIN$") || strings.EqualFold(base, "CONOUT$") {
		return true
	}
	if len(base) > 3 && (strings.EqualFold(base[:3], "COM") || strings.EqualFold(base[:3], "LPT")) {
		return isDeviceNumber(base[3:])
	}
	return false
}

// isDeviceNumber reports whether s is the number of a COM or LPT device: a
// digit, or the superscript 1, 2 or 3.
func isDeviceNumber(s string) bool {
	switch s {
	case "¹", "²", "³":
		return true
	}
	return len(s) == 1 && s[0] >= '0' && s[0] <= '9'
}
