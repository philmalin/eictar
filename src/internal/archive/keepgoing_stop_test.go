package archive

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/philmalin/eictar/src/internal/format"
	"github.com/philmalin/eictar/src/internal/pipeline"
	"github.com/philmalin/eictar/src/internal/testutil"
)

// TestKeepGoingStopsWhenTheRunStops: when the archive cannot take a member
// (here the member limit, which AppendMember refuses as a write that fails
// does), --keep-going does not go on. The files after it did not fail: the
// walk ends, no warning blames them, and the error of the run is reported
// once, with no file path in front of it (doc/design.eml 10.4).
func TestKeepGoingStopsWhenTheRunStops(t *testing.T) {
	old := maxIndexMembers
	t.Cleanup(func() { maxIndexMembers = old })
	maxIndexMembers = 3

	tree := testutil.NewTree(t)
	tree.Dir("t", 0o755)
	data := make([]byte, 20<<10)
	for i := 0; i < 300; i++ {
		data[0] = byte(i)
		tree.File(fmt.Sprintf("t/f%03d", i), 0o644, data)
	}

	rep := &recordingReporter{}
	stats, err := CreateArchive(CreateConfig{
		Archive: filepath.Join(t.TempDir(), "x.ect"),
		Paths:   []string{"t"}, BaseDir: tree.Root, Workers: 1, KeepGoing: true,
		Options: Options{Codec: "none"}, Reporter: rep,
	})
	if !errors.Is(err, format.ErrIndexTooLarge) {
		t.Fatalf("err = %v, want ErrIndexTooLarge", err)
	}
	if len(rep.warnings) != 0 || stats.Failed != 0 {
		t.Errorf("%d warnings, %d failed members, want none: the walk should have stopped at once; first: %q",
			len(rep.warnings), stats.Failed, rep.warnings)
	}
	// The path in the error is the one that AppendMember names, once.
	if n := strings.Count(err.Error(), "t/f"); n != 1 {
		t.Errorf("the error names a path %d times: %v", n, err)
	}
}

// stopSrcPaths is srcPaths for the test of a run that stops. It counts the
// opens of files. The file after the armAt-th waits until the archive write
// has failed, and then for the run to take notice; so no open after it can
// be of an entry that the walk read after the failure.
type stopSrcPaths struct {
	osSrcPaths
	armAt  int
	armed  func() // called at the armAt-th open
	failed chan struct{}
	stop   func() error // the Err of the builder of the run
	t      *testing.T

	mu    sync.Mutex
	opens int
}

func (p *stopSrcPaths) count() {
	p.mu.Lock()
	p.opens++
	n := p.opens
	p.mu.Unlock()
	if n == p.armAt {
		p.armed()
	}
	if n == p.armAt+1 {
		select {
		case <-p.failed:
		case <-time.After(10 * time.Second):
			p.t.Error("the archive write did not fail")
			return
		}
		// The emitter records the error just after the write returns.
		for deadline := time.Now().Add(10 * time.Second); p.stop() == nil; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				p.t.Error("the run did not record the error")
				return
			}
		}
	}
}

func (p *stopSrcPaths) Open(path string) (srcFile, error) {
	p.count()
	return p.osSrcPaths.Open(path)
}

func (p *stopSrcPaths) OpenNoFollow(path string) (srcFile, error) {
	p.count()
	return p.osSrcPaths.OpenNoFollow(path)
}

func (p *stopSrcPaths) OpenRoot(path string) (srcDir, error) {
	d, err := p.osSrcPaths.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	return &stopSrcDir{srcDir: d, p: p}, nil
}

// stopSrcDir counts the opens of the files of a directory. The walk opens a
// file through its directory (openWalked).
type stopSrcDir struct {
	srcDir
	p *stopSrcPaths
}

func (d *stopSrcDir) OpenRoot(name string) (srcDir, error) {
	sub, err := d.srcDir.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	return &stopSrcDir{srcDir: sub, p: d.p}, nil
}

func (d *stopSrcDir) OpenFile(name string, flag int, perm fs.FileMode) (srcFile, error) {
	d.p.count()
	return d.srcDir.OpenFile(name, flag, perm)
}

// TestKeepGoingStopsOnAFailedWrite: the archive write fails (ENOSPC) after the
// first members, under --keep-going. The run reports that error alone: no
// warning, no failed member, and the walk opens no file after the one that it
// was reading when the write failed (v1.1.5 review D3). The second case is
// -u in digest mode, which opens and hashes the unchanged files too.
func TestKeepGoingStopsOnAFailedWrite(t *testing.T) {
	const files = 60
	for _, update := range []bool{false, true} {
		name := "create"
		if update {
			name = "update digest"
		}
		t.Run(name, func(t *testing.T) {
			tree := testutil.NewTree(t)
			tree.Dir("t", 0o755)
			data := make([]byte, 20<<10)
			write := func(i int, tag byte) {
				data[0], data[1] = byte(i), tag
				tree.File(fmt.Sprintf("t/f%03d", i), 0o644, data)
			}
			for i := 0; i < files; i++ {
				write(i, 0)
			}
			archive := filepath.Join(t.TempDir(), "x.ect")
			cfg := CreateConfig{
				Archive: archive, Paths: []string{"t"}, BaseDir: tree.Root,
				Workers: 2, KeepGoing: true, Options: Options{Codec: "none"},
			}
			// The first two files open twice when -u changes them: once to
			// hash, once to store.
			armAt := 2
			if update {
				if _, err := CreateArchive(cfg); err != nil {
					t.Fatal(err)
				}
				write(0, 1)
				write(1, 1)
				armAt = 4
			}

			var armed atomic.Bool
			failed := make(chan struct{})
			sp := &stopSrcPaths{armAt: armAt, armed: func() { armed.Store(true) }, failed: failed, t: t}
			saved := srcPaths
			srcPaths = sp
			builderStarted = func(b *pipeline.Builder) { sp.stop = b.Err }
			t.Cleanup(func() { srcPaths, builderStarted = saved, nil })

			rep := &recordingReporter{}
			cfg.Reporter = rep
			var stats Stats
			err := withFS(&faultFS{failIf: func(op, _ string) bool {
				if op != "write" || !armed.Load() {
					return false
				}
				close(failed)
				return true
			}}, func() error {
				var err error
				if update {
					stats, err = AppendArchive(AppendConfig{CreateConfig: cfg, UpdateMode: UpdateDigest})
				} else {
					stats, err = CreateArchive(cfg)
				}
				return err
			})
			if !errors.Is(err, syscall.ENOSPC) {
				t.Fatalf("err = %v, want ENOSPC", err)
			}
			if len(rep.warnings) != 0 || stats.Failed != 0 {
				t.Errorf("%d warnings, %d failed members, want none; first: %q", len(rep.warnings), stats.Failed, rep.warnings)
			}
			if sp.opens > armAt+1 {
				t.Errorf("%d files opened, %d after the write failed", sp.opens, sp.opens-armAt-1)
			}
		})
	}
}

// TestRecompressStopsWithTheErrorOfTheRun: a recompress that the member limit
// stops reports that error with the path that AppendMember names, once, and
// not the path of the member that met the stopped run.
func TestRecompressStopsWithTheErrorOfTheRun(t *testing.T) {
	old := maxIndexMembers
	t.Cleanup(func() { maxIndexMembers = old })

	tree := testutil.NewTree(t)
	tree.Dir("t", 0o755)
	// Many members, so that the loop that adds them meets the stopped run.
	for i := 0; i < 300; i++ {
		tree.Text(fmt.Sprintf("t/f%03d", i), 0o644, strings.Repeat("data ", 4000+i))
	}
	archive := filepath.Join(t.TempDir(), "x.ect")
	if _, err := CreateArchive(CreateConfig{
		Archive: archive, Paths: []string{"t"}, BaseDir: tree.Root, Options: Options{Codec: "none"},
	}); err != nil {
		t.Fatal(err)
	}
	maxIndexMembers = 2
	_, err := CompactArchive(CompactConfig{Archive: archive, Recompress: &RecompressConfig{Codec: "zstd"}})
	if !errors.Is(err, format.ErrIndexTooLarge) {
		t.Fatalf("err = %v, want ErrIndexTooLarge", err)
	}
	if n := strings.Count(err.Error(), "t/f"); n != 1 {
		t.Errorf("the error names a path %d times: %v", n, err)
	}
}
