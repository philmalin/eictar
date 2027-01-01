package archive

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/philmalin/eictar/src/internal/meta"
)

// maxLinks is the number of symbolic links or junctions that resolveArchive
// follows in one path, matching resolve_other.go.
const maxLinks = 40

// errTooManyLinks is returned when resolveArchive follows more than maxLinks
// reparse points.
var errTooManyLinks = errors.New("too many symbolic links")

// resolveArchive gives the path of the file that -f names, with each symbolic
// link and junction resolved in a single pass. Every reparse point encountered
// - including one inside the target of another link - must pass mayFollowLink
// before its target is expanded (doc/Security_Audit_Pass_2.eml finding 41,
// doc/gemini-review.eml S1).
//
// The last name can be missing: then the result names a file that does not
// exist yet, and what does not exist is not a link. A missing intermediate
// directory is an error.
func resolveArchive(path string) (string, error) {
	done, rest := splitWindowsPath(path)
	links := 0
	for len(rest) > 0 {
		name := rest[0]
		rest = rest[1:]
		next := filepath.Join(done, name)
		fi, err := os.Lstat(next)
		if errors.Is(err, fs.ErrNotExist) && len(rest) == 0 {
			return next, nil
		}
		if err != nil {
			return "", fmt.Errorf("resolving %s: %w", path, err)
		}
		if !meta.IsReparsePoint(fi) {
			done = next
			continue
		}
		if !mayFollowLink(next, fi) {
			return "", fmt.Errorf("%s: %w; the program does not follow it", next, ErrUnsafeLink)
		}
		to, err := os.Readlink(next)
		if errors.Is(err, syscall.EINVAL) {
			// A non-name-surrogate reparse point (for example a cloud file
			// placeholder) is not a link or junction; keep it as a normal entry.
			done = next
			continue
		}
		if err != nil {
			return "", fmt.Errorf("resolving %s: %w", path, err)
		}
		if links++; links > maxLinks {
			return "", fmt.Errorf("resolving %s: %w", path, errTooManyLinks)
		}
		toRoot, toNames := splitWindowsPath(to)
		if toRoot != "" {
			if toRoot == `\` {
				// Root-relative target (\dir\file) keeps the current volume.
				done = filepath.VolumeName(done) + `\`
			} else {
				done = toRoot
			}
		}
		rest = append(toNames, rest...)
	}
	if done == "" {
		return ".", nil
	}
	return done, nil
}

// splitWindowsPath splits p into its root prefix (volume and/or leading
// backslash, or "" for a relative path) and its non-empty, non-"." path
// components.
func splitWindowsPath(p string) (root string, names []string) {
	p = filepath.FromSlash(p)
	vol := filepath.VolumeName(p)
	after := p[len(vol):]
	if vol != "" {
		if strings.HasPrefix(after, `\`) {
			root = vol + `\`
			after = after[1:]
		} else {
			root = vol
		}
	} else if strings.HasPrefix(after, `\`) {
		root = `\`
		after = after[1:]
	}
	for part := range strings.SplitSeq(after, `\`) {
		if part != "" && part != "." {
			names = append(names, part)
		}
	}
	return root, names
}
