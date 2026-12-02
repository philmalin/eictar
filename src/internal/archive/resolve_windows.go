package archive

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/philmalin/eictar/src/internal/meta"
)

// resolveArchive gives the path of the file that -f names, with each link
// resolved. Each link and each junction in the path as the user typed it
// must pass mayFollowLink: on Windows, its owner must be the caller, the
// owner of its directory, or the system (meta.MayFollow,
// doc/Security_Audit_Pass_2.eml finding 41). Then filepath.EvalSymlinks
// resolves the symbolic links. A path that does not exist is given as it
// is.
func resolveArchive(path string) (string, error) {
	if err := checkLinks(path); err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(path)
	switch {
	case err == nil:
		return resolved, nil
	case errors.Is(err, fs.ErrNotExist):
		return path, nil
	}
	return "", fmt.Errorf("resolving %s: %w", path, err)
}

// checkLinks applies mayFollowLink to each part of path that is a reparse
// point: a symbolic link, a junction, or another kind, which
// meta.MayFollow allows when it names no other file.
func checkLinks(path string) error {
	clean := filepath.Clean(path)
	// The walk starts at the root of the path: the volume and a separator
	// (C:\). A separator alone made \C:, which is no path, and the walk
	// stopped there.
	prefix := filepath.VolumeName(clean)
	rest := clean[len(prefix):]
	if sep := string(filepath.Separator); strings.HasPrefix(rest, sep) {
		prefix += sep
		rest = rest[len(sep):]
	}
	for _, part := range strings.Split(rest, string(filepath.Separator)) {
		prefix = filepath.Join(prefix, part)
		fi, err := os.Lstat(prefix)
		if err != nil {
			return nil // what does not exist is not a link; the caller reports it
		}
		if meta.IsReparsePoint(fi) && !mayFollowLink(prefix, fi) {
			return fmt.Errorf("%s: %w; the program does not follow it", prefix, ErrUnsafeLink)
		}
	}
	return nil
}
