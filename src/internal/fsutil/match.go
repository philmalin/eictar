package fsutil

import (
	"path"
	"strings"
)

// Match reports whether a stored member path matches a user-supplied pattern.
//
// A pattern matches when it equals the path, when it glob-matches it, or when
// it names a directory the path lies under. That last rule is what makes
// `eictar -xf a.ect src` extract everything below src, which is what a user
// means by naming a directory.
//
// A pattern with no slash also matches by name, at any depth: it matches a
// path when it matches any component of it. That is what makes "*.go" find
// src/main.go, and it keeps the directory rule for a name found deeper
// down: "node_modules" takes a/node_modules and everything below it. Until
// the stress tester, it matched only the last component, so it took the
// directory a/node_modules and left its contents behind (doc/testing.md 4).
// Pattern is a user-supplied glob pattern cleaned once for repeated matching.
type Pattern struct {
	clean    string
	hasSlash bool
}

// CleanPattern normalises one pattern for repeated Match calls.
func CleanPattern(pattern string) Pattern {
	c := strings.TrimSuffix(path.Clean(pattern), "/")
	return Pattern{clean: c, hasSlash: strings.Contains(c, "/")}
}

// Match reports whether memberPath matches p.
func (p Pattern) Match(memberPath string) bool {
	if p.clean == "" || p.clean == "." {
		return true
	}

	if p.clean == memberPath {
		return true
	}
	if len(memberPath) > len(p.clean) && memberPath[len(p.clean)] == '/' && strings.HasPrefix(memberPath, p.clean) {
		return true
	}
	// path.Match treats / as a separator, so "*.go" does not match "a/b.go".
	// Match the full path first, then each name in it, which is what shell
	// habits lead people to expect from a bare "*.go".
	if ok, err := path.Match(p.clean, memberPath); err == nil && ok {
		return true
	}
	if !p.hasSlash {
		for name := range strings.SplitSeq(memberPath, "/") {
			if ok, err := path.Match(p.clean, name); err == nil && ok {
				return true
			}
		}
	}
	return false
}

// Patterns is a list of cleaned glob patterns for matching many member paths.
type Patterns []Pattern

// CleanPatterns normalises patterns once for repeated MatchAny and
// MatchAnyOrParent calls.
func CleanPatterns(patterns []string) Patterns {
	if len(patterns) == 0 {
		return nil
	}
	out := make(Patterns, len(patterns))
	for i, p := range patterns {
		out[i] = CleanPattern(p)
	}
	return out
}

// MatchAny reports whether any pattern in ps matches memberPath.
func (ps Patterns) MatchAny(memberPath string) bool {
	for _, p := range ps {
		if p.Match(memberPath) {
			return true
		}
	}
	return false
}

// MatchAnyOrParent reports whether any pattern in ps matches memberPath or a
// directory above it.
func (ps Patterns) MatchAnyOrParent(memberPath string) bool {
	if len(ps) == 0 {
		return false
	}
	for p := memberPath; ; {
		if ps.MatchAny(p) {
			return true
		}
		i := strings.LastIndexByte(p, '/')
		if i <= 0 {
			return false
		}
		p = p[:i]
	}
}

func Match(pattern, memberPath string) bool {
	return CleanPattern(pattern).Match(memberPath)
}

// MatchAnyOrParent reports whether any pattern matches the path or a
// directory above it. It is --exclude on a read: an excluded directory takes
// its contents, as the walk that made the archive did not enter it. Match
// alone takes the contents of a directory that a pattern names, or that a
// pattern with no "/" matches by name, but not of one that a glob with a "/"
// matches: "src/sub*" matches src/sub, and not src/sub/c.txt.
func MatchAnyOrParent(patterns []string, memberPath string) bool {
	if len(patterns) == 0 {
		return false
	}
	for _, raw := range patterns {
		pat := CleanPattern(raw)
		for p := memberPath; ; {
			if pat.Match(p) {
				return true
			}
			i := strings.LastIndexByte(p, '/')
			if i <= 0 {
				break
			}
			p = p[:i]
		}
	}
	return false
}

// MatchAny reports whether any pattern matches.
func MatchAny(patterns []string, memberPath string) bool {
	for _, p := range patterns {
		if Match(p, memberPath) {
			return true
		}
	}
	return false
}
