package archive

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/philmalin/eictar/src/internal/codec"
	"github.com/philmalin/eictar/src/internal/testutil"
)

// TestCreateChecksPathsFirst: a requested path that is not there stops the
// run before the encryption is set up, the archive file is made, and any
// dictionary work starts. The error is the missing path, with a plain name
// for the operation.
func TestCreateChecksPathsFirst(t *testing.T) {
	saved := trainDict
	t.Cleanup(func() { trainDict = saved })
	trained := 0
	trainDict = func(n string, p codec.Params, samples [][]byte, size int, id uint32) ([]byte, error) {
		trained++
		return saved(n, p, samples, size, id)
	}
	tree := testutil.NewTree(t)
	tree.Text("here.txt", 0o644, "content")
	rep := &recordingReporter{}
	cfg := CreateConfig{
		Archive:    filepath.Join(t.TempDir(), "a.ect"),
		Paths:      []string{"here.txt", "Missing"},
		BaseDir:    tree.Root,
		Options:    Options{Codec: "zstd", Params: codec.Params{"train": "on"}},
		Reporter:   rep,
		Encryption: &EncryptionConfig{Passphrase: nil, Params: testKDF},
	}
	// An empty passphrase is an error of its own: if the encryption were set
	// up first, that error would come out instead.
	_, err := CreateArchive(cfg)
	if !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), "stat "+tree.Path("Missing")+":") ||
		strings.Contains(err.Error(), "statat") {
		t.Errorf("error %v, want stat of the missing path", err)
	}
	if trained != 0 || len(rep.warnings) != 0 {
		t.Errorf("dictionary work ran: %d trainings, warnings %q", trained, rep.warnings)
	}
	if _, err := os.Lstat(cfg.Archive); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the archive file exists (%v)", err)
	}
}

// TestAppendChecksPathsFirst: -r and -u stop at a missing path before the
// passphrase of the archive is asked for.
func TestAppendChecksPathsFirst(t *testing.T) {
	tree := testutil.NewTree(t)
	tree.Text("here.txt", 0o644, "content")
	archive := filepath.Join(t.TempDir(), "a.ect")
	if _, err := CreateArchive(CreateConfig{
		Archive: archive, Paths: []string{"here.txt"}, BaseDir: tree.Root, Options: Options{Codec: "zstd"},
		Encryption: &EncryptionConfig{Passphrase: []byte("correct horse"), Params: testKDF},
	}); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"", UpdateNewer} {
		asked := 0
		_, err := AppendArchive(AppendConfig{
			CreateConfig: CreateConfig{Archive: archive, Paths: []string{"Missing"}, BaseDir: tree.Root, Options: Options{Codec: "zstd"}},
			Open: OpenOptions{Passphrase: func() ([]byte, error) {
				asked++
				return []byte("correct horse"), nil
			}},
			UpdateMode: mode,
		})
		if !errors.Is(err, fs.ErrNotExist) || strings.Contains(err.Error(), "statat") || asked != 0 {
			t.Errorf("mode %q: error %v, passphrase asked %d times", mode, err, asked)
		}
	}
}

// TestCheckPaths: what counts as missing. A link that leads nowhere is
// there, and archived. A path that an exclusion removes is not walked.
func TestCheckPaths(t *testing.T) {
	tree := testutil.NewTree(t)
	tree.Text("f", 0o644, "x").Symlink("dangling", "nowhere")
	for _, tc := range []struct {
		name string
		cfg  CreateConfig
		want bool
	}{
		{"file", CreateConfig{Paths: []string{"f"}}, false},
		{"dangling link", CreateConfig{Paths: []string{"dangling"}}, false},
		{"no base, file with a slash", CreateConfig{Paths: []string{"f/"}}, false},
		{"no base, dangling link with a slash", CreateConfig{Paths: []string{"dangling/"}}, false},
		{"missing", CreateConfig{Paths: []string{"f", "gone"}}, true},
		{"missing under a missing directory", CreateConfig{Paths: []string{"gone/x"}}, true},
		{"missing but excluded", CreateConfig{Paths: []string{"gone"}, Exclude: []string{"gone"}}, false},
	} {
		tc.cfg.BaseDir = tree.Root
		if strings.HasPrefix(tc.name, "no base") {
			tc.cfg.BaseDir = ""
			tc.cfg.Paths = []string{tree.Root + string(filepath.Separator) + tc.cfg.Paths[0]}
		}
		err := CheckPaths(tc.cfg)
		if got := err != nil; got != tc.want || (got && !errors.Is(err, fs.ErrNotExist)) {
			t.Errorf("%s: error %v, want error %v", tc.name, err, tc.want)
		}
	}
}

// TestPlainOp: the walk names an operation by its os function, not by the
// *at function of os.Root.
func TestPlainOp(t *testing.T) {
	for op, want := range map[string]string{
		"statat": "stat", "openat": "open", "readlinkat": "readlink",
		"mkdirat": "mkdir", "removeat": "remove", "renameat": "rename", "linkat": "link",
		"symlinkat": "symlink", "chmodat": "chmod", "chownat": "chown", "lchownat": "lchown",
		"chtimesat": "chtimes", "stat": "stat", "read": "read",
	} {
		if got := plainOp(op); got != want {
			t.Errorf("plainOp(%q) = %q, want %q", op, got, want)
		}
	}
	err := atPath(&fs.PathError{Op: "statat", Path: "x", Err: fs.ErrNotExist}, "a/x")
	if err.Error() != "stat a/x: file does not exist" {
		t.Errorf("atPath gives %q", err)
	}
}

// TestWalkErrorHasPlainOp: a requested path with a parent that is not there
// is reported by the walk, with no *at name.
func TestWalkErrorHasPlainOp(t *testing.T) {
	tree := testutil.NewTree(t)
	for _, p := range []string{"Missing", "gone/x"} {
		w := newWalker(walkOptions{baseDir: tree.Root}, func(entry) error { return nil })
		err := w.Walk(p)
		if !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s: %v", p, err)
		}
		if strings.HasPrefix(err.Error(), "statat") || strings.HasPrefix(err.Error(), "openat") {
			t.Errorf("%s: %v has an *at name", p, err)
		}
	}
}

// TestNoDictionaryNotices: with too few files to measure, the notice says
// so. Where a measurement finds that no dictionary pays, it says that.
func TestNoDictionaryNotices(t *testing.T) {
	tree := testutil.NewTree(t)
	tree.Dir("few", 0o755)
	for _, n := range []string{"a", "b", "c"} {
		tree.Text("few/"+n, 0o644, strings.Repeat(n, 100))
	}
	rep := &recordingReporter{}
	dictCreate(t, tree, false, codec.Params{"train": "on"}, rep, "few")
	if len(rep.warnings) != 1 || !strings.Contains(rep.warnings[0], "too few files to measure") ||
		strings.Contains(rep.warnings[0], "saves less") {
		t.Errorf("warnings %q", rep.warnings)
	}
}
