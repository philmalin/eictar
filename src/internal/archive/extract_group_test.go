package archive

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"testing"

	"github.com/philmalin/eictar/src/internal/format"
	"github.com/philmalin/eictar/src/internal/testutil"
)

func members(size uint64, paths ...string) []*format.Member {
	var out []*format.Member
	for _, p := range paths {
		out = append(out, &format.Member{Path: p, Size: size})
	}
	return out
}

// jobsOf groups files and returns the paths of each job. It checks that every
// file is in exactly one job.
func jobsOf(t *testing.T, files []*format.Member, workers int) [][]string {
	t.Helper()
	var jobs [][]string
	seen := map[string]int{}
	for job := range directoryJobs(sortByDirectory(files), workers) {
		if len(job) == 0 {
			t.Fatal("an empty job")
		}
		var p []string
		for _, m := range job {
			p = append(p, m.Path)
			seen[m.Path]++
		}
		jobs = append(jobs, p)
	}
	for _, m := range files {
		if seen[m.Path] != 1 {
			t.Errorf("%s is in %d jobs", m.Path, seen[m.Path])
		}
	}
	return jobs
}

func dirsOf(job []string) map[string]bool {
	dirs := map[string]bool{}
	for _, p := range job {
		dirs[path.Dir(p)] = true
	}
	return dirs
}

// TestGroupByDirectory: a directory is in one job, even when the sorted order
// of paths cuts it by a subdirectory (a/b.txt, a/b/c, a/c.txt); a directory
// above 1/workers of the files or of the bytes is cut into parts, in order.
func TestGroupByDirectory(t *testing.T) {
	t.Run("interleaved", func(t *testing.T) {
		files := members(1, "a/b.txt", "a/b/c", "a/c.txt", "a/d/e", "z")
		jobs := jobsOf(t, files, 1)
		// A part is ceil(5/4) = 2 files, so packs hold at most 2 files.
		want := "[[z] [a/b.txt a/c.txt] [a/b/c a/d/e]]"
		if got := fmt.Sprint(jobs); got != want {
			t.Errorf("jobs %s, want %s", got, want)
		}
	})

	t.Run("a directory is never shared unless it is split", func(t *testing.T) {
		var paths []string
		for d := range 10 {
			for f := range 5 {
				paths = append(paths, fmt.Sprintf("d%d/f%d", d, f))
				// A subdirectory name that sorts between "d1" and "d1/x".
				paths = append(paths, fmt.Sprintf("d%d-x/f%d", d, f))
			}
		}
		// 100 files, 4 workers: a directory of 5 is far below 1/4.
		owner := map[string]int{}
		for i, job := range jobsOf(t, members(1, paths...), 4) {
			for d := range dirsOf(job) {
				if j, ok := owner[d]; ok && j != i {
					t.Errorf("directory %s is in jobs %d and %d", d, j, i)
				}
				owner[d] = i
			}
		}
	})

	t.Run("large directory is split by count", func(t *testing.T) {
		var paths []string
		for f := range 100 {
			paths = append(paths, fmt.Sprintf("big/f%03d", f))
		}
		paths = append(paths, "other/x")
		jobs := jobsOf(t, members(1, paths...), 4)
		// 101 files, 4 workers: a part is at most ceil(101/16) = 7 files.
		next := 0
		for _, j := range jobs {
			if !dirsOf(j)["big"] {
				continue
			}
			if len(dirsOf(j)) != 1 || len(j) > 7 {
				t.Errorf("job %v: want one directory, at most 7 files", j)
			}
			if want := fmt.Sprintf("big/f%03d", next); j[0] != want {
				t.Errorf("part starts at %s, want %s", j[0], want)
			}
			next += len(j)
		}
		if next != 100 {
			t.Errorf("parts hold %d files, want 100", next)
		}
	})

	t.Run("large directory is split by bytes", func(t *testing.T) {
		files := members(1000, "a/1", "a/2", "a/3", "a/4")
		for i := range 12 {
			files = append(files, members(1, fmt.Sprintf("s%d/x", i))...)
		}
		// 16 files over 4 workers: 4001 bytes, so a (4000) is above 1/4,
		// and a part is about 251 bytes: one file.
		var parts int
		for _, j := range jobsOf(t, files, 4) {
			if dirsOf(j)["a"] {
				parts++
				if len(j) != 1 {
					t.Errorf("part %v, want one file", j)
				}
			}
		}
		if parts != 4 {
			t.Errorf("%d parts of a, want 4", parts)
		}
	})

	t.Run("no sizes", func(t *testing.T) {
		var paths []string
		for f := range 40 {
			paths = append(paths, fmt.Sprintf("big/f%02d", f))
		}
		paths = append(paths, "a/x", "b/x")
		jobs := jobsOf(t, members(0, paths...), 2)
		if len(jobs) < 3 {
			t.Errorf("%d jobs, want big cut into parts", len(jobs))
		}
	})

	t.Run("small directories are packed", func(t *testing.T) {
		var paths []string
		for d := range 400 {
			paths = append(paths, fmt.Sprintf("d%03d/f", d))
		}
		jobs := jobsOf(t, members(1, paths...), 2)
		// 400 files, 2 workers: each directory has one file, and a pack
		// holds at most packFiles of them.
		if len(jobs) != (400+packFiles-1)/packFiles {
			t.Errorf("%d jobs, want %d", len(jobs), (400+packFiles-1)/packFiles)
		}
		for _, j := range jobs {
			if len(j) > packFiles {
				t.Errorf("a job of %d files, want at most %d", len(j), packFiles)
			}
		}
	})

	t.Run("a pack holds whole directories and keeps a job for each worker", func(t *testing.T) {
		var paths []string
		for d := range 5 {
			for f := range 10 {
				paths = append(paths, fmt.Sprintf("d%d/f%d", d, f))
			}
		}
		// 50 files, 4 workers: a part is 4 files, so a directory of 10 is
		// above the pack limit and stays alone.
		jobs := jobsOf(t, members(1, paths...), 4)
		if len(jobs) != 5 {
			t.Errorf("%d jobs, want 5: %v", len(jobs), jobs)
		}
		for _, j := range jobs {
			if len(dirsOf(j)) != 1 {
				t.Errorf("job %v holds several directories", j)
			}
		}
	})
}

// TestExtractManyDirectories: with several workers, each directory comes out
// whole and right, as it does with one worker.
func TestExtractManyDirectories(t *testing.T) {
	tree := testutil.NewTree(t)
	want := map[string]string{}
	for d := range 6 {
		dir := fmt.Sprintf("d%d", d)
		tree.Dir(dir, 0o755).Dir(dir+"/s", 0o755)
		for f := range 40 {
			for _, p := range []string{fmt.Sprintf("%s/f%d", dir, f), fmt.Sprintf("%s/s/g%d", dir, f)} {
				body := fmt.Sprintf("content of %s", p)
				tree.Text(p, 0o644, body)
				want[p] = body
			}
		}
	}
	archive := mkArchive(t, tree, false, "d0", "d1", "d2", "d3", "d4", "d5")
	for _, workers := range []int{1, 4} {
		dest := t.TempDir()
		if _, err := Extract(ExtractConfig{Archive: archive, Destination: dest, Workers: workers}); err != nil {
			t.Fatalf("workers %d: %v", workers, err)
		}
		for p, body := range want {
			b, err := os.ReadFile(filepath.Join(dest, filepath.FromSlash(p)))
			if err != nil || string(b) != body {
				t.Errorf("workers %d: %s is %q, %v", workers, p, b, err)
			}
		}
	}
}
