package fsutil

import "testing"

func TestMatch(t *testing.T) {
	for _, tc := range []struct {
		pattern string
		path    string
		want    bool
	}{
		// Exact.
		{"a.txt", "a.txt", true},
		{"dir/a.txt", "dir/a.txt", true},
		{"a.txt", "b.txt", false},

		// Naming a directory takes everything under it, which is what a user
		// means by "extract src".
		{"src", "src/main.go", true},
		{"src", "src/deep/nested/file.go", true},
		{"src", "src", true},
		{"src", "srcfile.go", false}, // prefix, but not a directory boundary

		// A name with no slash matches at any depth, and a directory found
		// that way takes its contents too. Before the stress tester found
		// it, "src" took other/src and left other/src/file.go behind.
		{"src", "other/src", true},
		{"src", "other/src/file.go", true},
		{"src", "other/src/deep/file.go", true},
		{"node_modules", "a/b/node_modules/pkg/index.js", true},
		{"src", "other/srcs/file.go", false},        // a name, not a prefix of one
		{"*.d", "a/x.d/inside", true},               // a glob that names a directory
		{"other/src", "x/other/src/file.go", false}, // with a slash: from the root only

		// Globs against the whole path.
		{"src/*.go", "src/main.go", true},
		{"src/*.go", "src/sub/main.go", false}, // * does not cross separators
		{"src/*", "src/main.go", true},

		// A pattern with no separator also matches the base name, which is
		// what shell habits lead people to expect from "*.go".
		{"*.go", "src/main.go", true},
		{"*.go", "main.go", true},
		{"*.txt", "src/main.go", false},

		// Trailing slashes and cleaning.
		{"src/", "src/main.go", true},
		{"./src", "src/main.go", true},

		// An empty or dot pattern means everything.
		{".", "anything/at/all", true},
		{"", "anything", true},

		// Malformed globs must not match everything by accident.
		{"[", "a.txt", false},
	} {
		t.Run(tc.pattern+" vs "+tc.path, func(t *testing.T) {
			if got := Match(tc.pattern, tc.path); got != tc.want {
				t.Errorf("Match(%q, %q) = %v, want %v", tc.pattern, tc.path, got, tc.want)
			}
		})
	}
}

// A glob with a "/" that matches a directory does not match its contents,
// but on a read --exclude must take them, as the walk did not enter the
// directory.
func TestMatchAnyOrParent(t *testing.T) {
	patterns := []string{"src/sub*", "*.md"}
	for _, tc := range []struct {
		path string
		want bool
	}{
		{"src/sub", true},
		{"src/sub/c.txt", true},
		{"src/subtle/deep/x", true},
		{"src/a.txt", false},
		{"src", false},
		{"doc/notes.md/inner", true},
	} {
		if got := MatchAnyOrParent(patterns, tc.path); got != tc.want {
			t.Errorf("MatchAnyOrParent(%v, %q) = %v, want %v", patterns, tc.path, got, tc.want)
		}
	}
	if MatchAnyOrParent(nil, "a") {
		t.Error("no pattern matched a path")
	}
}

func TestMatchAny(t *testing.T) {
	patterns := []string{"src", "*.md"}

	for _, tc := range []struct {
		path string
		want bool
	}{
		{"src/main.go", true},
		{"README.md", true},
		{"doc/design.md", true},
		{"Makefile", false},
	} {
		if got := MatchAny(patterns, tc.path); got != tc.want {
			t.Errorf("MatchAny(%v, %q) = %v, want %v", patterns, tc.path, got, tc.want)
		}
	}

	if MatchAny(nil, "anything") {
		t.Error("no patterns should match nothing, not everything")
	}
}

// TestMatchByNameAndBelow: a pattern is the path itself even when it has the
// characters of a glob, and a pattern with a "/" takes what is below it.
func TestMatchByNameAndBelow(t *testing.T) {
	for _, tc := range []struct {
		pattern, path string
		want          bool
	}{
		{"a[1].txt", "a[1].txt", true}, // as a glob, [1] is the class of 1
		{"a[1].txt", "a1.txt", true},
		{"a/b", "a/b/c", true},
		{"a/b", "a/bc", false},
	} {
		if got := Match(tc.pattern, tc.path); got != tc.want {
			t.Errorf("Match(%q, %q) = %v, want %v", tc.pattern, tc.path, got, tc.want)
		}
	}
}

// TestCleanPatternsZeroAllocs checks that pre-cleaned Patterns, IsStoredPath,
// and WindowsNameProblem match without heap allocations.
func TestCleanPatternsZeroAllocs(t *testing.T) {
	if CleanPatterns(nil) != nil {
		t.Error("CleanPatterns(nil) should return nil")
	}
	ps := CleanPatterns([]string{"./src/sub*", "*.md", "node_modules/"})
	if !ps.MatchAnyOrParent("src/sub/deep/file.txt") || ps.MatchAnyOrParent("other/file.go") {
		t.Error("Patterns.MatchAnyOrParent gave the wrong result")
	}
	if !ps.MatchAny("a/b/node_modules/pkg") || ps.MatchAny("a/b/file.go") {
		t.Error("Patterns.MatchAny gave the wrong result")
	}
	for name, fn := range map[string]func(){
		"MatchAny":           func() { _ = ps.MatchAny("a/b/c/d.go") },
		"MatchAnyOrParent":   func() { _ = ps.MatchAnyOrParent("a/b/c/d.go") },
		"IsStoredPath":       func() { _ = IsStoredPath("a/b/c/d.go") },
		"WindowsNameProblem": func() { _ = WindowsNameProblem("a/b/c/d.go") },
	} {
		if allocs := testing.AllocsPerRun(100, fn); allocs != 0 {
			t.Errorf("%s allocated %.1f times per call, want 0", name, allocs)
		}
	}
}
