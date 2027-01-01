//go:build !windows

package archive

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// TestRenameNew: the rename of a create that found no archive makes the
// new name, or fails with fs.ErrExist and changes nothing. It must do so
// on a file system with no hard links too, where link(2) fails for every
// file, and the check before the rename decides (doc/design.eml 9.6).
func TestRenameNew(t *testing.T) {
	for _, links := range []bool{true, false} {
		if !links {
			hardLink = func(string, string) error { return syscall.EPERM }
		}
		t.Cleanup(func() { hardLink = os.Link })
		dir := t.TempDir()
		old, path := filepath.Join(dir, "tmp"), filepath.Join(dir, "a.ect")
		write := func(name, s string) {
			if err := os.WriteFile(name, []byte(s), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		content := func(name string) string {
			b, err := os.ReadFile(name)
			if err != nil {
				return "none"
			}
			return string(b)
		}

		write(old, "new")
		if err := renameNew(old, path); err != nil {
			t.Fatalf("links %v: a free name: %v", links, err)
		}
		if content(path) != "new" || content(old) != "none" {
			t.Errorf("links %v: after the rename, the path has %q and the old name %q", links, content(path), content(old))
		}

		write(old, "mine")
		if err := renameNew(old, path); !errors.Is(err, fs.ErrExist) {
			t.Errorf("links %v: a name in use: got %v, want fs.ErrExist", links, err)
		}
		if content(path) != "new" || content(old) != "mine" {
			t.Errorf("links %v: a refused rename changed the files: %q and %q", links, content(path), content(old))
		}

		// A check that fails for another reason stops the rename too.
		under := filepath.Join(path, "x")
		if err := renameNew(old, under); err == nil || errors.Is(err, fs.ErrExist) {
			t.Errorf("links %v: a name under a file: got %v, want the error of the check", links, err)
		}
		if content(old) != "mine" {
			t.Errorf("links %v: the failed rename lost the file", links)
		}
	}
}

// TestRenameNewFallbackAndRemove checks that renameNew falls back to os.Rename
// only on unsupported-link errors, returns unrelated errors directly, and
// treats a failed post-link unlink as non-fatal (doc/gemini-review.eml I1).
func TestRenameNewFallbackAndRemove(t *testing.T) {
	t.Cleanup(func() {
		hardLink = os.Link
		removeLink = os.Remove
	})

	// Unrelated link errors must not fall back to os.Rename.
	for _, linkErr := range []error{syscall.ENOSPC, syscall.EACCES, syscall.EDQUOT} {
		dir := t.TempDir()
		old, dst := filepath.Join(dir, "tmp"), filepath.Join(dir, "a.ect")
		if err := os.WriteFile(old, []byte("data"), 0o644); err != nil {
			t.Fatal(err)
		}
		hardLink = func(string, string) error { return linkErr }
		if err := renameNew(old, dst); !errors.Is(err, linkErr) {
			t.Errorf("linkErr %v: got %v, want %v", linkErr, err, linkErr)
		}
		if _, err := os.Stat(dst); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("linkErr %v: fallback created %s", linkErr, dst)
		}
	}

	// Unsupported-link errors fall back to os.Rename.
	for _, linkErr := range []error{syscall.EOPNOTSUPP, syscall.ENOSYS, syscall.EXDEV} {
		dir := t.TempDir()
		old, dst := filepath.Join(dir, "tmp"), filepath.Join(dir, "a.ect")
		if err := os.WriteFile(old, []byte("data"), 0o644); err != nil {
			t.Fatal(err)
		}
		hardLink = func(string, string) error { return linkErr }
		if err := renameNew(old, dst); err != nil {
			t.Errorf("unsupported %v: got %v, want nil", linkErr, err)
		}
		if b, err := os.ReadFile(dst); err != nil || string(b) != "data" {
			t.Errorf("unsupported %v: dst = %q, %v", linkErr, b, err)
		}
	}

	// Post-link remove failure is non-fatal once newpath is committed.
	dir := t.TempDir()
	old, dst := filepath.Join(dir, "tmp"), filepath.Join(dir, "a.ect")
	if err := os.WriteFile(old, []byte("committed"), 0o644); err != nil {
		t.Fatal(err)
	}
	hardLink = os.Link
	removeLink = func(string) error { return syscall.EPERM }
	if err := renameNew(old, dst); err != nil {
		t.Fatalf("post-link remove error: got %v, want nil", err)
	}
	if b, err := os.ReadFile(dst); err != nil || string(b) != "committed" {
		t.Errorf("dst = %q, %v", b, err)
	}
}
