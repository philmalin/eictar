package archive

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/philmalin/eictar/src/internal/format"
	"github.com/philmalin/eictar/src/internal/testutil"
)

// readCountPaths is srcPaths for the tests of how often a file is read. It
// counts the bytes read from each file, by the name that the walk gave it,
// and the opens. A file of the map `serve` is read from those bytes, not from
// the disk: a file that changed after the walk.
type readCountPaths struct {
	osSrcPaths
	mu    sync.Mutex
	bytes map[string]int64
	opens map[string]int
	serve map[string][]byte
}

func newReadCountPaths() *readCountPaths {
	return &readCountPaths{bytes: map[string]int64{}, opens: map[string]int{}, serve: map[string][]byte{}}
}

func (p *readCountPaths) wrap(name string, f srcFile, err error) (srcFile, error) {
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	p.opens[name]++
	p.mu.Unlock()
	return &readCountFile{srcFile: f, p: p, name: name}, nil
}

func (p *readCountPaths) Open(path string) (srcFile, error) {
	f, err := p.osSrcPaths.Open(path)
	return p.wrap(path, f, err)
}

func (p *readCountPaths) OpenNoFollow(path string) (srcFile, error) {
	f, err := p.osSrcPaths.OpenNoFollow(path)
	return p.wrap(path, f, err)
}

func (p *readCountPaths) OpenRoot(path string) (srcDir, error) {
	d, err := p.osSrcPaths.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	return &readCountDir{srcDir: d, p: p, base: path}, nil
}

type readCountDir struct {
	srcDir
	p    *readCountPaths
	base string
}

func (d *readCountDir) OpenRoot(name string) (srcDir, error) {
	sub, err := d.srcDir.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	return &readCountDir{srcDir: sub, p: d.p, base: filepath.Join(d.base, name)}, nil
}

func (d *readCountDir) OpenFile(name string, flag int, perm fs.FileMode) (srcFile, error) {
	f, err := d.srcDir.OpenFile(name, flag, perm)
	return d.p.wrap(filepath.Join(d.base, name), f, err)
}

type readCountFile struct {
	srcFile
	p    *readCountPaths
	name string
}

func (f *readCountFile) ReadAt(b []byte, off int64) (int, error) {
	f.p.mu.Lock()
	content, replaced := f.p.serve[f.name]
	f.p.mu.Unlock()
	var n int
	var err error
	if replaced {
		if off >= int64(len(content)) {
			return 0, io.EOF
		}
		n = copy(b, content[off:])
		if n < len(b) {
			err = io.EOF
		}
	} else {
		n, err = f.srcFile.ReadAt(b, off)
	}
	f.p.mu.Lock()
	f.p.bytes[f.name] += int64(n)
	f.p.mu.Unlock()
	return n, err
}

// sameSizeTree makes files of one size: `unique` with content of their own, and
// `copies` of one more content.
func sameSizeTree(t testing.TB, size, unique, copies int) *testutil.Tree {
	tree := testutil.NewTree(t)
	tree.Dir("t", 0o755)
	rng := rand.New(rand.NewPCG(1, 2))
	fill := func() []byte {
		b := make([]byte, size)
		for i := range b {
			b[i] = byte(rng.Uint32())
		}
		return b
	}
	for i := 0; i < unique; i++ {
		tree.File(fmt.Sprintf("t/u%03d", i), 0o644, fill())
	}
	dup := fill()
	for i := 0; i < copies; i++ {
		tree.File(fmt.Sprintf("t/c%03d", i), 0o644, dup)
	}
	return tree
}

func useSrcPaths(t *testing.T, p srcPathFS) {
	saved := srcPaths
	srcPaths = p
	t.Cleanup(func() { srcPaths = saved })
}

func smallConfig(tree *testutil.Tree, encrypted bool) (CreateConfig, VerifyConfig) {
	cfg := CreateConfig{
		Archive: filepath.Join(tree.Root, "..", "x.ect"), Paths: []string{"t"}, BaseDir: tree.Root,
		Workers: 2, Options: Options{Codec: "zstd"},
	}
	var ver VerifyConfig
	if encrypted {
		cfg.Encryption = &EncryptionConfig{Passphrase: []byte("pw"), Params: testKDF}
		ver.Open = OpenOptions{Passphrase: passphrase("pw")}
	}
	return cfg, ver
}

// TestSmallFilesAreReadOnce: a file of one chunk or less whose size is the
// size of stored content is read once, whether it is a copy (shared) or not
// (stored). Before, the hash pass and the store pass read it twice (v1.1.5
// review E6). The archive verifies, the copies share, and the others are
// stored in full.
func TestSmallFilesAreReadOnce(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		t.Run(fmt.Sprintf("encrypted=%v", encrypted), func(t *testing.T) {
			const size, unique, copies = 3000, 30, 10
			tree := sameSizeTree(t, size, unique, copies)
			cfg, ver := smallConfig(tree, encrypted)
			ver.Archive = cfg.Archive
			p := newReadCountPaths()
			useSrcPaths(t, p)
			if _, err := CreateArchive(cfg); err != nil {
				t.Fatal(err)
			}
			if got := len(p.bytes); got != unique+copies {
				t.Errorf("%d files read, want %d", got, unique+copies)
			}
			for name, n := range p.bytes {
				if n != size {
					t.Errorf("%s: %d bytes read, want %d (one pass)", name, n, size)
				}
				if p.opens[name] != 1 {
					t.Errorf("%s opened %d times", name, p.opens[name])
				}
			}
			if _, err := VerifyArchive(ver); err != nil {
				t.Fatal(err)
			}
			r, err := OpenWith(cfg.Archive, ver.Open)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			var stored, shared int
			for _, m := range r.Members() {
				switch {
				case !m.Type.HasPayload():
				case m.Data != 0:
					shared++
				case m.Size == size && len(m.Chunks) == 1 && len(m.Digest) > 0:
					stored++
				default:
					t.Errorf("%s: size %d, %d chunks, data %d", m.Path, m.Size, len(m.Chunks), m.Data)
				}
			}
			if stored != unique+1 || shared != copies-1 {
				t.Errorf("%d stored, %d shared; want %d and %d", stored, shared, unique+1, copies-1)
			}
		})
	}
}

// TestSmallFileThatChangedWhileRead: the walk saw 3000 bytes. A file that
// has shrunk since is stored with the bytes read, with their size and their
// digest, and is not looked up. A file that has grown is cut at the size that
// the walk saw. Both as before, when the second pass read the file.
func TestSmallFileThatChangedWhileRead(t *testing.T) {
	const size = 3000
	tree := sameSizeTree(t, size, 6, 0)
	cfg, ver := smallConfig(tree, false)
	ver.Archive = cfg.Archive
	p := newReadCountPaths()
	useSrcPaths(t, p)

	other := make([]byte, size+500)
	for i := range other {
		other[i] = byte(i * 7)
	}
	p.serve[filepath.Join(tree.Root, "t/u002")] = other[:1000] // shrunk
	p.serve[filepath.Join(tree.Root, "t/u003")] = other        // grown
	// u004 shrank to the whole of s, a stored file of that smaller size. The
	// capturer does not look a changed file up: the file goes to the
	// pipeline in full, and the emitter, which finds equal content by its
	// digest, may share it. Either way its size is 1500.
	tree.File("t/s", 0o644, other[1000:2500])
	p.serve[filepath.Join(tree.Root, "t/u004")] = other[1000:2500]
	// u005 was emptied.
	p.serve[filepath.Join(tree.Root, "t/u005")] = []byte{}

	if _, err := CreateArchive(cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyArchive(ver); err != nil {
		t.Fatal(err)
	}
	r, err := OpenWith(cfg.Archive, ver.Open)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	want := map[string]uint64{"t/u002": 1000, "t/u003": size, "t/u004": 1500, "t/u005": 0}
	for _, m := range r.Members() {
		if w, ok := want[m.Path]; ok {
			chunks := 1
			if w == 0 {
				chunks = 0
			}
			// The emitter shares a file with the content of an owner, as it
			// did before: u004 is the content of s.
			if m.Path == "t/u004" && m.Data != 0 && m.Size == w {
				delete(want, m.Path)
				continue
			}
			if m.Size != w || m.Data != 0 || len(m.Chunks) != chunks || (w == 0 && m.ChunkSize != 0) {
				t.Errorf("%s: size %d, data %d, %d chunks, chunk size %d; want size %d, %d chunks, stored",
					m.Path, m.Size, m.Data, len(m.Chunks), m.ChunkSize, w, chunks)
			}
			delete(want, m.Path)
		}
	}
	if len(want) != 0 {
		t.Errorf("not in the archive: %v", want)
	}
}

// TestSmallFilesAllocateLittle: a create of small files of a stored size
// does not allocate a copy buffer and a hasher for each file (v1.1.5 review
// E6). Before, 600 files of 3000 bytes allocated 50 KiB each for each pass.
func TestSmallFilesAllocateLittle(t *testing.T) {
	const files = 600
	tree := sameSizeTree(t, 3000, files, 0)
	cfg, _ := smallConfig(tree, false)
	cfg.Workers = 1
	cfg.Options.Codec = "none"
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	if _, err := CreateArchive(cfg); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&after)
	perFile := (after.TotalAlloc - before.TotalAlloc) / files
	t.Logf("%d bytes allocated for each file", perFile)
	if perFile > 40<<10 {
		t.Errorf("%d bytes allocated for each file, want less than 40 KiB", perFile)
	}
}

// TestSmallReadLimit: a file is read once when it is one chunk or less, and
// not more than smallReadMax; a larger one is read twice when its size is
// stored. The boundaries are inside.
func TestSmallReadLimit(t *testing.T) {
	const files = 4
	for _, tc := range []struct {
		name        string
		size, chunk int
		passes      int
	}{
		{"the chunk size", 4096, 4096, 1},
		{"over the chunk size", 4097, 4096, 2},
		{"the limit", smallReadMax, 0, 1},
		{"over the limit", smallReadMax + 1, 0, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tree := sameSizeTree(t, tc.size, files, 0)
			// The archive holds a file of that size before the run, so that
			// the size is stored for every file: the table of sizes of a
			// run grows when the emitter writes, which is not at a set time.
			tree.File("a/seed", 0o644, bytes.Repeat([]byte{7}, tc.size))
			cfg, ver := smallConfig(tree, false)
			cfg.Options.ChunkSize = tc.chunk
			cfg.Options.Codec = "none"
			cfg.Paths = []string{"a"}
			ver.Archive = cfg.Archive
			if _, err := CreateArchive(cfg); err != nil {
				t.Fatal(err)
			}
			p := newReadCountPaths()
			useSrcPaths(t, p)
			cfg.Paths = []string{"t"}
			if _, err := AppendArchive(AppendConfig{CreateConfig: cfg}); err != nil {
				t.Fatal(err)
			}
			var total int64
			for _, n := range p.bytes {
				total += n
			}
			if want := int64(tc.size) * files * int64(tc.passes); total != want {
				t.Errorf("%d bytes read, want %d", total, want)
			}
			if _, err := VerifyArchive(ver); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestSmallFileAgainstAnOldOwner: an append that adds a copy of a small file
// of an earlier run shares its content, because the capturer checks the old
// owner (the emitter alone would store the copy in full). When the old owner
// is damaged, the run warns and stores the first copy in full; the second
// copy then shares that one.
func TestSmallFileAgainstAnOldOwner(t *testing.T) {
	for _, damaged := range []bool{false, true} {
		t.Run(fmt.Sprintf("damaged=%v", damaged), func(t *testing.T) {
			tree := testutil.NewTree(t)
			content := bytes.Repeat([]byte("old owner "), 300)
			tree.File("a/f", 0o644, content)
			tree.File("b/f", 0o644, content)
			tree.File("b/g", 0o644, content)
			cfg, ver := smallConfig(tree, false)
			cfg.Options.Codec = "none"
			cfg.Paths = []string{"a"}
			ver.Archive = cfg.Archive
			if _, err := CreateArchive(cfg); err != nil {
				t.Fatal(err)
			}
			r, err := OpenWith(cfg.Archive, ver.Open)
			if err != nil {
				t.Fatal(err)
			}
			owner := r.Members()[len(r.Members())-1]
			r.Close()
			if damaged {
				b := readAll(t, cfg.Archive)
				b[owner.Offset+owner.Length/2] ^= 0x10
				if err := os.WriteFile(cfg.Archive, b, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			rep := &recordingReporter{}
			cfg.Reporter = rep
			cfg.Paths = []string{"b"}
			if _, err := AppendArchive(AppendConfig{CreateConfig: cfg}); err != nil {
				t.Fatal(err)
			}
			wantWarnings := 0
			if damaged {
				wantWarnings = 1
			}
			if len(rep.warnings) != wantWarnings || (damaged && !strings.Contains(rep.warnings[0], "damaged")) {
				t.Errorf("warnings %q, want %d", rep.warnings, wantWarnings)
			}

			r, err = OpenWith(cfg.Archive, ver.Open)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			var stored, shared int
			for _, m := range r.Members() {
				if !strings.HasPrefix(m.Path, "b/") || !m.Type.HasPayload() {
					continue
				}
				if m.Data != 0 {
					shared++
				} else {
					stored++
				}
				if !damaged && m.Data != owner.ID {
					t.Errorf("%s: data %d, want the old owner %d", m.Path, m.Data, owner.ID)
				}
			}
			if wantStored := map[bool]int{false: 0, true: 1}[damaged]; stored != wantStored || shared != 2-wantStored {
				t.Errorf("%d stored, %d shared; want %d stored", stored, shared, wantStored)
			}
		})
	}
}

// TestHardlinkOfAFileThatIsShared: a file that goes the two-pass way (more
// than a chunk) and shares an old owner is still the first name of its
// inode, and a second name becomes a hardlink to it.
func TestHardlinkOfAFileThatIsShared(t *testing.T) {
	tree := testutil.NewTree(t)
	content := bytes.Repeat([]byte("old owner "), 300)
	tree.File("a/f", 0o644, content)
	tree.File("b/f", 0o644, content)
	tree.Hardlink("b/g", "b/f")
	cfg, ver := smallConfig(tree, false)
	cfg.Options.Codec = "none"
	cfg.Options.ChunkSize = 1024 // the file is more than a chunk
	cfg.Paths = []string{"a"}
	ver.Archive = cfg.Archive
	if _, err := CreateArchive(cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Paths = []string{"b"}
	if _, err := AppendArchive(AppendConfig{CreateConfig: cfg}); err != nil {
		t.Fatal(err)
	}
	r, err := OpenWith(cfg.Archive, ver.Open)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	ids := map[string]uint64{}
	for _, m := range r.Members() {
		ids[m.Path] = m.ID
		if m.Path == "b/g" && (m.Type != format.TypeHardlink || m.HardlinkTo != ids["b/f"]) {
			t.Errorf("b/g: type %v, target %d; want a hardlink to b/f (%d)", m.Type, m.HardlinkTo, ids["b/f"])
		}
	}
	if ids["b/g"] == 0 {
		t.Error("b/g is not in the archive")
	}
}
