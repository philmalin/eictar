package archive

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// cleanupFS makes an append fail, and can make the clean-up fail too. Only
// the file that the append opens for reading and writing is wrapped.
type cleanupFS struct {
	fileSystem
	failWrite    bool // the first write puts half of its bytes and fails
	failSync     bool // each sync fails
	failTruncate bool // each truncate fails
}

func (f cleanupFS) OpenArchive(path string, flag int) (archiveFile, error) {
	af, err := f.fileSystem.OpenArchive(path, flag)
	if err != nil || flag != os.O_RDWR {
		return af, err
	}
	return &cleanupFile{archiveFile: af, cfg: f}, nil
}

type cleanupFile struct {
	archiveFile
	cfg    cleanupFS
	writes int
}

func (f *cleanupFile) Write(p []byte) (int, error) {
	f.writes++
	if f.cfg.failWrite && f.writes == 1 {
		n, _ := f.archiveFile.Write(p[:len(p)/2])
		return n, &os.PathError{Op: "write", Path: f.Name(), Err: syscall.EIO}
	}
	return f.archiveFile.Write(p)
}

func (f *cleanupFile) Sync() error {
	if f.cfg.failSync {
		return &os.PathError{Op: "sync", Path: f.Name(), Err: syscall.EIO}
	}
	return f.archiveFile.Sync()
}

func (f *cleanupFile) Truncate(n int64) error {
	if f.cfg.failTruncate {
		return &os.PathError{Op: "truncate", Path: f.Name(), Err: syscall.ENOSPC}
	}
	return f.archiveFile.Truncate(n)
}

// failedAppend makes an archive, then appends one more file with the faults
// of cfg. It returns the error of the append, the archive path, and the
// bytes that the archive had before the append.
func failedAppend(t *testing.T, cfg cleanupFS) (string, []byte, error) {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "a"), make([]byte, 5000), 0o644); err != nil {
		t.Fatal(err)
	}
	arc := filepath.Join(dir, "x.ect")
	if _, err := CreateArchive(CreateConfig{Archive: arc, Paths: []string{"src"}, BaseDir: dir, Workers: 1}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(arc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "b"), []byte("new content of b, not in the archive"), 0o644); err != nil {
		t.Fatal(err)
	}

	saved := fsys
	cfg.fileSystem = saved
	fsys = cfg
	defer func() { fsys = saved }()
	_, err = AppendArchive(AppendConfig{CreateConfig: CreateConfig{Archive: arc, Paths: []string{"src/b"}, BaseDir: dir, Workers: 1}})
	return arc, before, err
}

// TestFailedAppendCutBackFails: an append fails, and the cut back fails too.
// The error says so, names the cause of the cut, and names --repair. It is
// not damage, so the exit code stays 4. The first case reaches the clean-up
// through Abort, and the second through Close.
func TestFailedAppendCutBackFails(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cfg   cleanupFS
		cause error
	}{
		{"abort", cleanupFS{failWrite: true, failTruncate: true}, syscall.EIO},
		{"close", cleanupFS{failSync: true, failTruncate: true}, syscall.EIO},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := failedAppend(t, tc.cfg)
			if err == nil {
				t.Fatal("append did not fail")
			}
			if strings.Contains(err.Error(), "\n") {
				t.Errorf("error %q has a newline: the program prints it on one line", err)
			}
			for _, want := range []string{"could not be cut back to its old length", "--repair", "no space left"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q lacks %q", err, want)
				}
			}
			if !errors.Is(err, tc.cause) || !errors.Is(err, syscall.ENOSPC) {
				t.Errorf("error %q does not wrap the cause of the append and the cause of the cut", err)
			}
			if IsDamage(err) {
				t.Errorf("error %q counts as damage", err)
			}
		})
	}
}

// TestFailedAppendCutBackWorks: when the cut back works, the error is the
// error of the append alone, and the archive has the bytes that it had.
func TestFailedAppendCutBackWorks(t *testing.T) {
	arc, before, err := failedAppend(t, cleanupFS{failWrite: true})
	if err == nil {
		t.Fatal("append did not fail")
	}
	if strings.Contains(err.Error(), "--repair") || strings.Contains(err.Error(), "cut back") {
		t.Errorf("error %q speaks of a failed clean-up", err)
	}
	after, rerr := os.ReadFile(arc)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if !bytes.Equal(before, after) {
		t.Errorf("archive changed: %d bytes before, %d after", len(before), len(after))
	}
}
