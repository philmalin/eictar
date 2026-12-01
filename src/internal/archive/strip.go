package archive

import (
	"cmp"
	"runtime"
	"slices"
	"sort"
	"strings"

	"github.com/philmalin/eictar/src/internal/format"
	"github.com/philmalin/eictar/src/internal/fsutil"
)

// windowsNames is true where extraction writes to Windows. Windows reads
// some member paths as other paths, and does not tell upper from lower case
// (doc/Security_Audit_Pass_2.eml, finding 33). The tests set it on the
// other systems.
var windowsNames = runtime.GOOS == "windows"

// canonical reports whether extraction can write the member path p: p is in
// the stored form, and on Windows, no name in it is read as another path.
// checkPath refuses any other path, and gives the reason.
func canonical(p string) bool {
	return fsutil.IsStoredPath(p) && (!windowsNames || fsutil.WindowsNameProblem(p) == "")
}

// stripPath removes the first n components of the stored path p, as
// --strip-components does (doc/design.eml 10.14). It reports false when p
// has n components or fewer: nothing of it is left to write.
func stripPath(p string, n int) (string, bool) {
	for range n {
		i := strings.IndexByte(p, '/')
		if i < 0 {
			return "", false
		}
		p = p[i+1:]
	}
	return p, p != ""
}

// stripMembers gives the members of a selection their paths after
// --strip-components, in path order. members is the caller's own copy, as
// selectMembers takes, and comes in path order: the order of the stored
// paths decides which member of a collision is kept.
//
// A member with n components or fewer is left out. A member whose path
// extraction cannot write keeps it, and the check before the write refuses
// it. Then dropCollisions leaves out the earlier member of each collision.
// what says what happens to a member that is left out, for the warning:
// "not extracted" or "not compared".
func stripMembers(members []format.Member, n int, rep Reporter, what string) ([]format.Member, int) {
	type stripped struct {
		m    format.Member
		from string
	}
	kept := make([]stripped, 0, len(members))
	for _, m := range members {
		from := m.Path
		// Stripped, "../../etc/x" would become a path that passes, and on
		// Windows, "x\../etc/x" would lose the name that Windows reads.
		if canonical(m.Path) {
			p, ok := stripPath(m.Path, n)
			if !ok {
				continue
			}
			m.Path = p
		}
		kept = append(kept, stripped{m, from})
	}
	sort.SliceStable(kept, func(i, j int) bool { return kept[i].m.Path < kept[j].m.Path })

	out := members[:0] // in place, as selectMembers
	from := make([]string, 0, len(kept))
	for _, s := range kept {
		out = append(out, s.m)
		from = append(from, s.from)
	}
	return dropCollisions(out, from, true, rep, what)
}

// collisionKey gives the members that extraction writes to one file one
// key. Windows does not tell upper from lower case, so there the key is the
// path in upper case. NTFS compares names with a table of upper case
// letters, which strings.ToUpper follows for each letter but a few.
// strings.ToUpper gives U+FFFD for each byte that is not UTF-8, and Windows
// cannot create such a name (doc/design.eml 15.1).
func collisionKey(p string) string {
	if windowsNames {
		return strings.ToUpper(p)
	}
	return p
}

// dropCollisions leaves out the earlier member of each collision, with a
// warning, and counts it. Two members collide when extraction writes them
// to one file: they have one path after --strip-components, or on Windows,
// paths that differ only in case (collisionKey). The later member in the order of the stored paths is
// kept. from has the stored path of each member, or is nil when the paths
// are the stored paths. stripped says that the paths are after
// --strip-components, for the warning. Two directories are not a
// collision: the contents of both go into the one directory, which takes
// the metadata of the later one. The members that are kept stay in their
// order.
//
// An archive made on another system can have two paths that differ only
// in case.
func dropCollisions(members []format.Member, from []string, stripped bool, rep Reporter, what string) ([]format.Member, int) {
	if from == nil {
		from = make([]string, len(members))
		for i := range members {
			from[i] = members[i].Path
		}
	}
	keys := make([]string, len(members))
	order := make([]int, len(members))
	for i := range members {
		keys[i], order[i] = collisionKey(members[i].Path), i
	}
	slices.SortStableFunc(order, func(a, b int) int {
		return cmp.Or(cmp.Compare(keys[a], keys[b]), cmp.Compare(from[a], from[b]))
	})

	drop := make([]bool, len(members))
	collided := 0
	for k := 0; k+1 < len(order); k++ {
		a, b := order[k], order[k+1]
		if keys[a] != keys[b] {
			continue
		}
		// With no strip, both of two members with one path are written, as
		// before. Only a crafted index has them, and the checks of each
		// write apply to both (doc/design.eml 7.6). The tests of those
		// checks use them.
		if !stripped && members[a].Path == members[b].Path {
			continue
		}
		drop[a] = true
		if members[a].Type == format.TypeDir && members[b].Type == format.TypeDir {
			continue
		}
		collided++
		if rep != nil {
			why := "has the same path after --strip-components"
			if members[a].Path != members[b].Path {
				why = "has the same path on Windows, where upper and lower case are the same"
			}
			rep.Warn("%s: %s: %s %s", from[a], what, from[b], why)
		}
	}

	out := members[:0]
	for i := range members {
		if !drop[i] {
			out = append(out, members[i])
		}
	}
	return out, collided
}
