package archive

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/philmalin/eictar/src/internal/format"
	"github.com/philmalin/eictar/src/internal/fsutil"
	"github.com/philmalin/eictar/src/internal/testutil"
)

// Tests of doc/Security_Audit_Pass_2.eml, finding 33: Windows reads some
// member paths as other paths, and does not tell upper from lower case. The
// checks are lexical, so the tests run them on each system.

// onWindows makes extraction apply the rules of Windows to member paths
// until the test ends.
func onWindows(t *testing.T) {
	t.Helper()
	old := windowsNames
	windowsNames = true
	t.Cleanup(func() { windowsNames = old })
}

// oneMemberArchive gives an archive of the file a.txt, or of the directory
// d, whose path the test then forges.
func oneMemberArchive(t *testing.T, dir bool) string {
	t.Helper()
	tree := testutil.NewTree(t)
	name := "a.txt"
	if dir {
		name = "d"
		tree.Dir(name, 0o755)
	} else {
		tree.Text(name, 0o644, "content")
	}
	archivePath := filepath.Join(t.TempDir(), "a.ect")
	if _, err := CreateArchive(CreateConfig{
		Archive: archivePath, Paths: []string{name}, BaseDir: tree.Root, Options: Options{Codec: "none"},
	}); err != nil {
		t.Fatalf("CreateArchive: %v", err)
	}
	return archivePath
}

// TestWindowsRefusesNamesThatItReadsAsOtherPaths: on Windows, the
// directory x\.. is the destination, f. is f, and NUL is a device.
// Extraction, the dry run and --diff refuse each such member as an unsafe
// path. Before, a directory x\.. gave its metadata to the destination, and
// f and f. were two names of one file.
func TestWindowsRefusesNamesThatItReadsAsOtherPaths(t *testing.T) {
	onWindows(t)
	for _, c := range []struct {
		path string
		dir  bool
	}{
		{`x\..`, true}, {`d\sub`, true}, {"d.", true},
		{"f.", false}, {"f ", false}, {`a\b`, false}, {"f:stream", false},
		{"NUL", false}, {"aux.c", false}, {"d/COM1.txt", false},
	} {
		archivePath := oneMemberArchive(t, c.dir)
		forgeMemberPath(t, archivePath, c.path)
		dest := t.TempDir()
		if _, err := Extract(ExtractConfig{Archive: archivePath, Destination: dest}); !errors.Is(err, fsutil.ErrUnsafePath) {
			t.Errorf("%q: Extract = %v, want an unsafe path", c.path, err)
		}
		if entries, _ := os.ReadDir(dest); len(entries) != 0 {
			t.Errorf("%q: the destination holds %d entries, want none", c.path, len(entries))
		}
		if _, err := PlanExtract(ExtractConfig{Archive: archivePath, Destination: dest}, func(Planned) {}); !errors.Is(err, fsutil.ErrUnsafePath) {
			t.Errorf("%q: PlanExtract = %v, want an unsafe path", c.path, err)
		}
		if _, err := DiffArchive(DiffConfig{Archive: archivePath, BaseDir: dest, Reporter: &recordingReporter{}}); !errors.Is(err, fsutil.ErrUnsafePath) {
			t.Errorf("%q: DiffArchive = %v, want an unsafe path", c.path, err)
		}
	}
}

// TestOtherSystemsAllowWindowsNames: on the other systems, f. and a\b are
// ordinary names, and extract.
func TestOtherSystemsAllowWindowsNames(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows cannot create these names")
	}
	for _, p := range []string{"f.", `a\b`, "aux.c"} {
		archivePath := oneMemberArchive(t, false)
		forgeMemberPath(t, archivePath, p)
		dest := t.TempDir()
		if _, err := Extract(ExtractConfig{Archive: archivePath, Destination: dest}); err != nil {
			t.Errorf("%q: Extract = %v", p, err)
		}
		if got := readText(t, filepath.Join(dest, p)); got != "content" {
			t.Errorf("%q = %q", p, got)
		}
	}

	// --strip-components strips such a path as any other.
	archivePath := oneMemberArchive(t, false)
	forgeMemberPath(t, archivePath, `a\b/c`)
	dest := t.TempDir()
	if _, err := Extract(ExtractConfig{Archive: archivePath, Destination: dest, StripComponents: 1}); err != nil {
		t.Fatalf("Extract with a strip: %v", err)
	}
	if got := readText(t, filepath.Join(dest, "c")); got != "content" {
		t.Errorf("c = %q, want the stripped member", got)
	}
}

// TestWindowsNamesAreNotStripped: --strip-components 1 would make a\b/c into
// c, but Windows reads it as a/b/c. The member keeps its path, and the check
// refuses it, as for a path that is not in the stored form.
func TestWindowsNamesAreNotStripped(t *testing.T) {
	onWindows(t)
	archivePath := oneMemberArchive(t, false)
	forgeMemberPath(t, archivePath, `a\b/c`)
	dest := t.TempDir()
	if _, err := Extract(ExtractConfig{Archive: archivePath, Destination: dest, StripComponents: 1}); !errors.Is(err, fsutil.ErrUnsafePath) {
		t.Errorf("Extract = %v, want an unsafe path", err)
	}
	if _, err := os.Stat(filepath.Join(dest, "c")); err == nil {
		t.Error("the stripped member was extracted")
	}
}

// caseArchive gives an archive of t/F and t/f, which are one file on
// Windows. It skips on a filesystem where they are one file.
func caseArchive(t *testing.T) string {
	t.Helper()
	tree := testutil.NewTree(t)
	tree.Dir("t", 0o755)
	tree.Text("t/F", 0o644, "upper")
	tree.Text("t/f", 0o644, "lower")
	if entries, err := os.ReadDir(filepath.Join(tree.Root, "t")); err != nil || len(entries) != 2 {
		t.Skipf("this filesystem does not tell upper from lower case (%v)", err)
	}
	archivePath := filepath.Join(t.TempDir(), "a.ect")
	if _, err := CreateArchive(CreateConfig{
		Archive: archivePath, Paths: []string{"t"}, BaseDir: tree.Root, Options: Options{Codec: "none"},
	}); err != nil {
		t.Fatalf("CreateArchive: %v", err)
	}
	return archivePath
}

// TestWindowsCaseIsACollision: on Windows, t/F and t/f are one file. The
// later member in the order of the paths is extracted, and the earlier one
// is left out with a warning, as for a collision after --strip-components.
// Before, the second member wrote over the first, with no warning.
func TestWindowsCaseIsACollision(t *testing.T) {
	archivePath := caseArchive(t)
	onWindows(t)
	const want = "t/F: not extracted: t/f has the same path on Windows, where upper and lower case are the same"

	dest := t.TempDir()
	rep := &recordingReporter{}
	stats, err := Extract(ExtractConfig{Archive: archivePath, Destination: dest, Reporter: rep})
	if err != nil || stats.Collided != 1 || !slices.Contains(rep.warnings, want) {
		t.Errorf("Extract: %v, Collided %d, warnings %q; want Collided 1 and %q", err, stats.Collided, rep.warnings, want)
	}
	if got := readText(t, filepath.Join(dest, "t/f")); got != "lower" {
		t.Errorf("t/f = %q, want the later member's %q", got, "lower")
	}
	if _, err := os.Lstat(filepath.Join(dest, "t/F")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("t/F exists (%v): the earlier member was extracted", err)
	}

	stats, err = PlanExtract(ExtractConfig{Archive: archivePath, Destination: t.TempDir(), Reporter: &recordingReporter{}}, func(Planned) {})
	if err != nil || stats.Collided != 1 {
		t.Errorf("PlanExtract: %v, Collided %d; want 1", err, stats.Collided)
	}

	rep = &recordingReporter{}
	res, err := DiffArchive(DiffConfig{Archive: archivePath, BaseDir: dest, Reporter: rep})
	if err != nil || res.Collided != 1 || len(res.Differences) != 0 ||
		!slices.Contains(rep.warnings, "t/F: not compared: t/f has the same path on Windows, where upper and lower case are the same") {
		t.Errorf("DiffArchive: %v, Collided %d, differences %q, warnings %q", err, res.Collided, found(res), rep.warnings)
	}
}

// TestCaseMattersOnOtherSystems: elsewhere, t/F and t/f are two files.
func TestCaseMattersOnOtherSystems(t *testing.T) {
	archivePath := caseArchive(t)
	dest := t.TempDir()
	stats, err := Extract(ExtractConfig{Archive: archivePath, Destination: dest})
	if err != nil || stats.Collided != 0 {
		t.Fatalf("Extract: %v, Collided %d", err, stats.Collided)
	}
	if readText(t, filepath.Join(dest, "t/F")) != "upper" || readText(t, filepath.Join(dest, "t/f")) != "lower" {
		t.Error("t/F and t/f are not the two files")
	}
}

// TestDropCollisionsKeepsTheOrder: the members that are kept stay in their
// order, which --diff gives without a strip. Two directories are not a
// collision, and a directory and a file are.
func TestDropCollisionsKeepsTheOrder(t *testing.T) {
	onWindows(t)
	members := []format.Member{
		{Path: "b", Type: format.TypeReg},
		{Path: "a", Type: format.TypeReg},
		{Path: "D", Type: format.TypeDir},
		{Path: "A", Type: format.TypeReg},
		{Path: "d", Type: format.TypeDir},
		{Path: "C", Type: format.TypeReg},
		{Path: "c", Type: format.TypeDir},
	}
	rep := &recordingReporter{}
	out, collided := dropCollisions(members, nil, false, rep, "not extracted")
	var got []string
	for _, m := range out {
		got = append(got, m.Path)
	}
	if !slices.Equal(got, []string{"b", "a", "d", "c"}) || collided != 2 || len(rep.warnings) != 2 {
		t.Errorf("paths %q, collided %d, warnings %q; want [b a d c], 2, two warnings", got, collided, rep.warnings)
	}
}
