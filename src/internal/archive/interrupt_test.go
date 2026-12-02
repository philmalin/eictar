package archive

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/philmalin/eictar/src/internal/format"
	"github.com/philmalin/eictar/src/internal/interrupt"
)

// Tests of doc/Security_Audit_Pass_2.eml, finding 40: a signal ends the
// program before any deferred call runs. The functions that the handler
// runs remove the temporary file of a create and of a rewrite. The tests
// call interrupt.Cleanup, which the handler calls, in the middle of the
// work.

// interruptingReporter calls interrupt.Cleanup at the first member or the
// first progress, and then records the temporary files beside the archive.
type interruptingReporter struct {
	recordingReporter
	pattern string
	once    sync.Once
	left    []string
}

func (r *interruptingReporter) interrupt() {
	r.once.Do(func() {
		interrupt.Cleanup()
		r.left, _ = filepath.Glob(r.pattern)
	})
}

func (r *interruptingReporter) Member(*format.Member) { r.interrupt() }
func (r *interruptingReporter) Total(int64)           {}
func (r *interruptingReporter) Advance(int64)         { r.interrupt() }

// TestSignalRemovesTheFileOfACreate: a signal during a create leaves no
// .NAME.create-* file, and no archive. Before, the file stayed, with a
// part of the archive in it.
func TestSignalRemovesTheFileOfACreate(t *testing.T) {
	tree := mutTree(t)
	dir := t.TempDir()
	archivePath := filepath.Join(dir, "a.ect")
	rep := &interruptingReporter{pattern: filepath.Join(dir, ".a.ect.create-*")}
	CreateArchive(CreateConfig{
		Archive: archivePath, Paths: []string{"t"}, BaseDir: tree.Root, Reporter: rep,
		Options: Options{Codec: "none"},
	})
	called := false
	rep.once.Do(func() { called = true })
	if called {
		t.Fatal("the create reported no member")
	}
	if len(rep.left) != 0 {
		t.Errorf("after the signal, %q stays", rep.left)
	}
	if _, err := os.Lstat(archivePath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the archive exists (%v)", err)
	}
}

// TestSignalRemovesTheFileOfARewrite: a signal during a compact leaves no
// .NAME.rewrite-* file, and the old archive as it was.
func TestSignalRemovesTheFileOfARewrite(t *testing.T) {
	archivePath := mkArchive(t, mutTree(t), false, "t")
	before := readAll(t, archivePath)
	rep := &interruptingReporter{pattern: filepath.Join(filepath.Dir(archivePath), ".m.ect.rewrite-*")}
	CompactArchive(CompactConfig{Archive: archivePath, Reporter: rep, Recompress: &RecompressConfig{Codec: "none"}})
	called := false
	rep.once.Do(func() { called = true })
	if called {
		t.Fatal("the compact reported no progress")
	}
	if len(rep.left) != 0 {
		t.Errorf("after the signal, %q stays", rep.left)
	}
	if string(readAll(t, archivePath)) != string(before) {
		t.Error("the archive changed")
	}
}

// TestDoneWorkLeavesNoCleanup: after a create and a compact that end in the
// normal way, the handler has nothing of theirs to run. A function that
// stayed registered would close a file that the program uses again.
func TestDoneWorkLeavesNoCleanup(t *testing.T) {
	archivePath := mkArchive(t, mutTree(t), false, "t")
	if _, err := CompactArchive(CompactConfig{Archive: archivePath, Recompress: &RecompressConfig{Codec: "none"}}); err != nil {
		t.Fatal(err)
	}
	ran := false
	interrupt.Add(func() { ran = true })
	if n := interrupt.Pending(); n != 1 {
		t.Errorf("%d functions are registered, want only the one of the test", n)
	}
	interrupt.Cleanup()
	if !ran {
		t.Error("the function of the test did not run")
	}
}
