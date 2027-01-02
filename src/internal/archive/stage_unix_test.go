//go:build linux || darwin || freebsd || netbsd || openbsd

package archive

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/philmalin/eictar/src/internal/fsutil"
	"github.com/philmalin/eictar/src/internal/meta"
	"github.com/philmalin/eictar/src/internal/testutil"
)

// stageTree makes a tree with a pipe and a link in the directory d, and its
// archive.
func stageTree(t *testing.T) (*testutil.Tree, string) {
	t.Helper()
	if !pipesExtracted(t) {
		t.Skip("no pipes on this platform")
	}
	tree := testutil.NewTree(t)
	tree.Fifo("d/pipe", 0o666).Symlink("d/sym", "target")
	tree.SetTimes("d/pipe", time.Unix(1_500_000_000, 0), time.Unix(1_500_000_001, 0))
	return tree, mkArchive(t, tree, false, "d", "d/pipe", "d/sym")
}

// TestStagedNodeIsNotSwappedForAHardLink: the owner of a directory of the
// destination puts a hard link to another file at the name of the new node,
// right after the node is made. The owner, mode and times of a node are
// not set by name there, so that file is not changed, and the member is
// in place with its own metadata (doc/design.eml 7.7, doc/Security_Audit_Pass_2.eml
// finding 14).
//
// The owner is not tested: it needs root, and the file would belong to root
// already.
func TestStagedNodeIsNotSwappedForAHardLink(t *testing.T) {
	tree, archive := stageTree(t)
	oldTime := time.Unix(946_684_800, 0)

	for _, tc := range []struct {
		member string
		// plant is the call that the swap waits for.
		plant func(p func())
	}{
		{"pipe", func(p func()) {
			real := mkfifo
			mkfifo = func(dir *os.File, name string, mode uint32) error {
				err := real(dir, name, mode)
				p()
				return err
			}
		}},
		{"sym", func(p func()) {
			real := setLinkTimes
			setLinkTimes = func(dir *os.File, name string, atime, mtime int64) error {
				p()
				return real(dir, name, atime, mtime)
			}
		}},
	} {
		t.Run(tc.member, func(t *testing.T) {
			savedFifo, savedTimes := mkfifo, setLinkTimes
			t.Cleanup(func() { mkfifo, setLinkTimes = savedFifo, savedTimes })

			outside := filepath.Join(t.TempDir(), "secret")
			if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(outside, oldTime, oldTime); err != nil {
				t.Fatal(err)
			}
			dest := t.TempDir()
			final := filepath.Join(dest, "d", tc.member)
			tc.plant(func() {
				os.Remove(final)
				if err := os.Link(outside, final); err != nil {
					t.Error(err)
				}
			})
			if _, err := Extract(ExtractConfig{Archive: archive, Destination: dest,
				Restore: RestoreOptions{Permissions: true}}); err != nil {
				t.Fatal(err)
			}

			fi, err := os.Lstat(outside)
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm() != 0o600 || !fi.ModTime().Equal(oldTime) || fi.Sys().(*syscall.Stat_t).Nlink != 1 {
				t.Errorf("the outside file: mode %v, mtime %v, nlink %d; want 0600, %v, 1",
					fi.Mode(), fi.ModTime(), fi.Sys().(*syscall.Stat_t).Nlink, oldTime)
			}
			want, err := os.Lstat(tree.Path("d/" + tc.member))
			if err != nil {
				t.Fatal(err)
			}
			got, err := os.Lstat(final)
			if err != nil {
				t.Fatal(err)
			}
			if got.Mode() != want.Mode() || !got.ModTime().Equal(want.ModTime()) {
				t.Errorf("the member: mode %v, mtime %v; want %v, %v", got.Mode(), got.ModTime(), want.Mode(), want.ModTime())
			}
		})
	}
}

// TestStageIsNotLeftBehind: no private directory stays after an extraction,
// also when a step of making a node fails.
func TestStageIsNotLeftBehind(t *testing.T) {
	_, archive := stageTree(t)
	fail := errors.New("injected")
	for _, tc := range []struct {
		name string
		set  func()
		ok   bool
	}{
		{"no fault", func() {}, true},
		{"the mode", func() {
			chmodAt = func(*os.File, string, uint32) error { return fail }
		}, false},
		{"the times", func() {
			setLinkTimes = func(*os.File, string, int64, int64) error { return fail }
		}, false},
		{"the rename", func() {
			renameAt = func(*os.File, string, *os.File, string) error { return fail }
		}, false},
		{"the link", func() {
			symlinkAt = func(*os.File, string, string) error { return fail }
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chmod, times, rename, symlink := chmodAt, setLinkTimes, renameAt, symlinkAt
			t.Cleanup(func() { chmodAt, setLinkTimes, renameAt, symlinkAt = chmod, times, rename, symlink })
			tc.set()
			dest := t.TempDir()
			_, err := Extract(ExtractConfig{Archive: archive, Destination: dest, Restore: RestoreOptions{Permissions: true}})
			if tc.ok != (err == nil) || (err != nil && !errors.Is(err, fail)) {
				t.Errorf("error %v, want success = %v", err, tc.ok)
			}
			for _, p := range partFiles(t, dest) {
				t.Errorf("%s stays behind", p)
			}
		})
	}
}

// TestStageThatIsNotOurs: a private directory that another user made at the
// name is refused. A test cannot be another user, so the user that the check
// compares with is changed.
func TestStageThatIsNotOurs(t *testing.T) {
	_, archive := stageTree(t)
	saved := geteuid
	t.Cleanup(func() { geteuid = saved })
	geteuid = func() int { return saved() + 1 }

	for _, member := range []string{"d/pipe", "d/sym"} {
		dest := t.TempDir()
		_, err := Extract(ExtractConfig{Archive: archive, Destination: dest, Patterns: []string{member}})
		if !errors.Is(err, fsutil.ErrUnsafePath) || !strings.Contains(err.Error(), "not owned by this user") {
			t.Errorf("%s: error %v, want %v mentioning ownership", member, err, fsutil.ErrUnsafePath)
		}
		if _, err := os.Lstat(filepath.Join(dest, member)); err == nil {
			t.Errorf("%s: the node was made", member)
		}
		for _, p := range partFiles(t, dest) {
			t.Errorf("%s: %s stays behind", member, p)
		}
	}
}

// TestStageThatOthersCanWrite: another user renames the private directory,
// and puts at its name a directory that they own, as the owner of one that
// this user owns, and that others can write (mode 0777). A test as one user
// does the same with a real swap, between the mkdirat and the openat: the
// directory is the user's own, so only its mode is wrong.
func TestStageThatOthersCanWrite(t *testing.T) {
	_, archive := stageTree(t)
	saved := openDirAt
	t.Cleanup(func() { openDirAt = saved })
	openDirAt = func(parent *os.File, name string) (*os.File, error) {
		p := filepath.Join(parent.Name(), name)
		if err := os.Rename(p, p+"-moved"); err != nil {
			return nil, err
		}
		if err := os.Mkdir(p, 0o777); err != nil {
			return nil, err
		}
		if err := os.Chmod(p, 0o777); err != nil {
			return nil, err
		}
		return saved(parent, name)
	}

	for _, member := range []string{"d/pipe", "d/sym"} {
		dest := t.TempDir()
		_, err := Extract(ExtractConfig{Archive: archive, Destination: dest, Patterns: []string{member}})
		if !errors.Is(err, fsutil.ErrUnsafePath) || !strings.Contains(err.Error(), "default ACL") {
			t.Errorf("%s: error %v, want %v mentioning default ACL", member, err, fsutil.ErrUnsafePath)
		}
		if _, err := os.Lstat(filepath.Join(dest, member)); err == nil {
			t.Errorf("%s: the node was made", member)
		}
	}
}

// TestNodeThatThePlatformCannotMakeMakesNoStage: a platform with no call for a
// pipe skips it at once, and does not make a private directory, which would
// change the times of the directory that holds it (macOS).
func TestNodeThatThePlatformCannotMakeMakesNoStage(t *testing.T) {
	_, archive := stageTree(t)
	fifos := meta.Supports.Fifos
	made := 0
	saved := mkdirAt
	t.Cleanup(func() { meta.Supports.Fifos, mkdirAt = fifos, saved })
	meta.Supports.Fifos = false
	mkdirAt = func(dir *os.File, name string, mode uint32) error {
		made++
		return saved(dir, name, mode)
	}
	rep := &recordingReporter{}
	stats, err := Extract(ExtractConfig{Archive: archive, Destination: t.TempDir(), Patterns: []string{"d/pipe"}, Reporter: rep})
	if err != nil || stats.Skipped != 1 || made != 0 {
		t.Errorf("error %v, skipped %d, directories made %d; want nil, 1, 0", err, stats.Skipped, made)
	}
}
