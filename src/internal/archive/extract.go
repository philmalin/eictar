package archive

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"iter"
	"os"
	"path"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/philmalin/eictar/src/internal/codec"
	"github.com/philmalin/eictar/src/internal/format"
	"github.com/philmalin/eictar/src/internal/fsutil"
	"github.com/philmalin/eictar/src/internal/meta"
)

// ExtractConfig drives extraction.
type ExtractConfig struct {
	Archive      string
	Destination  string // created if absent
	Patterns     []string
	Exclude      []string       // --exclude and -X
	Regex        fsutil.Regexps // -R
	ExcludeRegex fsutil.Regexps // --exclude-regex
	Overwrite    OverwritePolicy
	ToStdout     io.Writer // when non-nil, content goes here instead of to files
	// StripComponents is --strip-components: the number of leading
	// components to remove from each path (doc/design.eml 10.14). The
	// patterns match the stored paths, before the strip.
	StripComponents int
	KeepGoing       bool
	Reporter        Reporter

	// Passphrase supplies the key for an encrypted archive.
	Passphrase PassphraseFunc
	// RequireEncryption refuses an archive that is not encrypted; see
	// ErrNotEncrypted.
	RequireEncryption bool
	// Workers is the number of extracting goroutines; 0 means GOMAXPROCS.
	// Extraction to stdout writes one ordered stream, with the workers
	// decoding the chunks of a member ahead of the writer.
	Workers int
	// MemoryLimit bounds what extraction may allocate; 0 takes a quarter of
	// RAM. It caps the worker count against the archive's chunk size.
	MemoryLimit int64

	// Restore selects which recorded metadata is applied.
	Restore RestoreOptions
}

// RestoreOptions selects the metadata extraction applies. The defaults are the
// safe ones: permission bits and times, user attributes and ACLs, nothing
// that needs privilege and nothing that grants it (doc/design.eml 7 and 14).
type RestoreOptions struct {
	// Permissions is -p: restore modes exactly, with setuid, setgid and
	// sticky, and not less the umask; restore POSIX ACLs as any user; and,
	// as root, the privileged extended attributes (doc/design.eml 7.7).
	Permissions bool
	Owner       bool // --preserve-owner: chown to the recorded owner; needs root
	Devices     bool // --preserve-devices: create device nodes; needs root
	NoXattrs    bool // --no-xattrs: apply no extended attributes but ACLs
	NoACLs      bool // --no-acls: apply no POSIX ACLs
}

// OverwritePolicy decides what happens when an extracted path already exists.
type OverwritePolicy int

const (
	OverwriteAlways OverwritePolicy = iota
	OverwriteNever
	OverwriteNewer
)

// extraction carries the state one Extract call shares across its phases.
type extraction struct {
	r     *Reader
	root  destDir
	cfg   ExtractConfig
	names *meta.Names

	mu    sync.Mutex // guards stats, the reporter, extracted and refused
	stats Stats
	// extracted records the regular files written in this run, by member
	// id, so that a hardlink can link to its target rather than copy it.
	extracted map[uint64]string
	// refused counts, by name, the extended attributes that the destination
	// did not take. They are listed in one notice at the end of the run.
	refused map[string]int
	// withheld counts the ACLs and privileged attributes that were not
	// restored because -p was not given, for one notice at the end.
	withheld int
	// umask is taken from each mode, unless -p or root (doc/design.eml 7.7).
	umask fs.FileMode
}

// Extract writes the matching members under cfg.Destination.
//
// All filesystem work goes through os.Root, which holds a descriptor on the
// destination and refuses any path that leaves it - including a path reached
// *through* a symbolic link. That is what stops the classic attack of an
// archive containing "evil -> /etc" followed by "evil/passwd"; a lexical check
// alone cannot (doc/design.eml 7).
func Extract(cfg ExtractConfig) (Stats, error) {
	r, err := OpenWith(cfg.Archive, OpenOptions{
		Passphrase: cfg.Passphrase, RequireEncryption: cfg.RequireEncryption,
	})
	if err != nil {
		return Stats{}, err
	}
	defer r.Close()

	members, byID, collided, err := cfg.selection(r)
	if err != nil {
		return Stats{}, err
	}

	if p := progressOf(cfg.Reporter); p != nil {
		p.Total(payloadTotal(members))
	}
	if cfg.ToStdout != nil {
		return extractToStdout(r, members, byID, cfg)
	}

	dest := cfg.Destination
	if dest == "" {
		dest = "."
	}
	if err := os.MkdirAll(dest, 0o777); err != nil {
		return Stats{}, fmt.Errorf("creating %s: %w", dest, err)
	}
	root, err := openBeneath(dest)
	if err != nil {
		return Stats{}, fmt.Errorf("opening %s: %w", dest, err)
	}
	defer root.Close()

	x := &extraction{
		r: r, root: root, cfg: cfg, names: meta.NewNames(),
		extracted: map[uint64]string{}, refused: map[string]int{},
	}
	// Read before the workers start: reading the umask sets it for a moment.
	if !cfg.Restore.Permissions && !meta.IsRoot() {
		x.umask = fs.FileMode(meta.Umask())
	}
	stats, err := x.run(members, byID)
	stats.Collided = collided
	x.reportRefused()
	return stats, err
}

// selection returns the members that cfg extracts, in path order, and every
// member of the archive by id. Tombstones are in the map: a live hardlink
// can point to one (§9.2). The members have their paths after
// --strip-components; the map keeps the stored paths. collided counts the
// members left out because a later member is written to the same file
// (dropCollisions).
func (cfg ExtractConfig) selection(r *Reader) (members []format.Member, byID map[uint64]*format.Member, collided int, err error) {
	members, err = selectMembers(r.Members(), cfg.Patterns, cfg.Regex)
	if err != nil {
		return nil, nil, 0, err
	}
	members = excludeMembers(members, cfg.Exclude, cfg.ExcludeRegex)
	members = withoutRoot(members, cfg.Reporter)
	sort.SliceStable(members, func(i, j int) bool { return members[i].Path < members[j].Path })
	if cfg.StripComponents > 0 {
		members, collided = stripMembers(members, cfg.StripComponents, cfg.Reporter, "not extracted")
	} else {
		members, collided = dropCollisions(members, nil, false, cfg.Reporter, "not extracted")
	}

	everything := r.AllMembers()
	byID = make(map[uint64]*format.Member, len(everything))
	for i := range everything {
		byID[everything[i].ID] = &everything[i]
	}
	return members, byID, collided, nil
}

// withoutRoot removes a member whose path is ".", the root of the archived
// tree. Applied, it would change the destination itself: a crafted archive
// made a destination of 0755 into 0777, and with --preserve-owner as root it
// could give the directory to another user (doc/Security_Audit.eml, finding
// 2). The writer never stores such a member.
func withoutRoot(members []format.Member, rep Reporter) []format.Member {
	out := members[:0] // in place, as selectMembers
	for _, m := range members {
		if m.Path == "." {
			if rep != nil {
				rep.Warn("the archive's entry for the root of its tree (.) is not applied to the destination")
			}
			continue
		}
		out = append(out, m)
	}
	return out
}

// mode is the mode to give an extracted node: the recorded bits, less the
// umask unless -p or root, as tar does. An archive must not make a file
// that everyone can write only because it says so.
func (x *extraction) mode(m *format.Member) fs.FileMode {
	return meta.FileMode(m.Mode, x.cfg.Restore.Permissions) &^ x.umask
}

// reportRefused gives the one notice for the extended attributes that the
// destination did not take (doc/design.eml 7.7): a macOS name on Linux, a
// Linux security.* name on FreeBSD, or any name on a filesystem without them.
func (x *extraction) withhold() {
	x.mu.Lock()
	x.withheld++
	x.mu.Unlock()
}

func (x *extraction) reportRefused() {
	if x.withheld > 0 && x.cfg.Reporter != nil {
		x.cfg.Reporter.Warn("%d ACLs or privileged extended attributes were not restored; -p restores them", x.withheld)
	}
	if len(x.refused) == 0 || x.cfg.Reporter == nil {
		return
	}
	names := make([]string, 0, len(x.refused))
	total := 0
	for name, n := range x.refused {
		names = append(names, name)
		total += n
	}
	sort.Strings(names)
	const shown = 8
	list := strings.Join(names[:min(shown, len(names))], ", ")
	if len(names) > shown {
		list += fmt.Sprintf(", and %d more", len(names)-shown)
	}
	x.cfg.Reporter.Warn("the destination did not take %d extended attributes (%d names): %s", total, len(names), list)
}

// run extracts in four phases.
//
//  1. Directories, links, pipes and devices, in path order, on this
//     goroutine. They carry no payload, the files need them to exist first,
//     and creating them in parallel would let the result depend on a race.
//  2. Regular files, across the workers.
//  3. Hardlinks, once their targets exist.
//  4. Directory metadata, deepest first, once every child exists: writing a
//     child changes its parent's mtime, and a default ACL set early would be
//     inherited by the files written into the directory.
func (x *extraction) run(members []format.Member, byID map[uint64]*format.Member) (Stats, error) {
	// The phases keep pointers into members, not copies: a member is about
	// 330 bytes, and the index can hold four million.
	var dirs, files, links []*format.Member

	for i := range members {
		m := &members[i]
		switch m.Type {
		case format.TypeReg:
			files = append(files, m)
			continue
		case format.TypeHardlink:
			links = append(links, m)
			continue
		}

		skipped, err := x.extractNode(m)
		if !x.record(m, skipped, err) {
			return x.stats, err
		}
		if m.Type == format.TypeDir && err == nil {
			dirs = append(dirs, m)
		}
	}

	if err := x.extractFiles(files); err != nil {
		return x.stats, err
	}

	w := x.newFileWorker()
	defer w.close()
	for _, m := range links {
		skipped, err := x.extractHardlink(w, m, byID)
		if !x.record(m, skipped, err) {
			return x.stats, err
		}
	}

	if err := x.finishDirs(dirs); err != nil {
		return x.stats, err
	}
	return x.stats, nil
}

// record counts one member's outcome. It reports false when the run must stop.
func (x *extraction) record(m *format.Member, skipped bool, err error) bool {
	x.mu.Lock()
	defer x.mu.Unlock()

	var notice *errSkipped
	switch {
	case errors.As(err, &notice):
		x.stats.Skipped++
		x.warnLocked("%v", notice)
	case err != nil:
		x.stats.Failed++
		if !x.cfg.KeepGoing {
			return false
		}
		x.warnLocked("%v", err)
	case skipped:
		x.stats.Skipped++
	default:
		x.stats.Members++
		x.stats.Bytes += m.Size
		if x.cfg.Reporter != nil {
			x.cfg.Reporter.Member(m)
		}
	}
	return true
}

// recordLateFailure counts a directory whose metadata failed in the final
// pass. Phase 1 counted it as extracted, so it moves from extracted to
// failed. It reports false when the run must stop.
func (x *extraction) recordLateFailure(err error) bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.stats.Members--
	x.stats.Failed++
	if !x.cfg.KeepGoing {
		return false
	}
	x.warnLocked("%v", err)
	return true
}

func (x *extraction) warnLocked(format string, args ...any) {
	if x.cfg.Reporter != nil {
		x.cfg.Reporter.Warn(format, args...)
	}
}

// extractNode handles everything without a payload: directories, symlinks,
// pipes, devices and sockets.
func (x *extraction) extractNode(m *format.Member) (bool, error) {
	if err := checkPath(m); err != nil {
		return false, err
	}

	switch m.Type {
	case format.TypeDir:
		// Created private; its real mode comes in the final pass, so that a
		// directory that ends up 0700 is never open while it is filled.
		if err := x.root.MkdirAll(m.Path, 0o700); err != nil {
			return false, unsafeOrRaw(x.root, m, err)
		}
		return false, nil

	case format.TypeSymlink:
		return x.writeSymlink(m)

	case format.TypeFIFO:
		return x.writeSpecial(m, func(dir *os.File, base string) error {
			return mkfifo(dir, base, 0o600)
		})

	case format.TypeCharDev, format.TypeBlockDev:
		if !x.cfg.Restore.Devices {
			return false, &errSkipped{reason: fmt.Sprintf("%s: device node skipped (use --preserve-devices, as root)", m.Path)}
		}
		char := m.Type == format.TypeCharDev
		return x.writeSpecial(m, func(dir *os.File, base string) error {
			return mknod(dir, base, char, 0o600, m.RDev[0], m.RDev[1])
		})

	case format.TypeSocket:
		return false, &errSkipped{reason: fmt.Sprintf("%s: socket ignored", m.Path)}

	default:
		return false, fmt.Errorf("member %q is a %s, which cannot be extracted", m.Path, m.Type)
	}
}

// checkPath is the lexical check that runs before os.Root does its own, so
// that a hostile path is reported as what it is. On Windows, it also
// refuses a path that Windows reads as another path, such as x\.., which is
// the destination (doc/Security_Audit_Pass_2.eml, finding 33).
func checkPath(m *format.Member) error {
	if !fsutil.IsStoredPath(m.Path) {
		return fmt.Errorf("%w: member %q is not in canonical stored form", fsutil.ErrUnsafePath, m.Path)
	}
	if windowsNames {
		if why := fsutil.WindowsNameProblem(m.Path); why != "" {
			return fmt.Errorf("%w: member %q: %s", fsutil.ErrUnsafePath, m.Path, why)
		}
	}
	return nil
}

// parent opens the directory that will hold m, creating it private if it does
// not exist. The descriptor comes from os.Root, so the *at calls made against
// it with a single name component stay inside the destination.
func (x *extraction) parent(m *format.Member) (destFile, string, error) {
	dir, base := path.Split(m.Path)
	dir = path.Clean(dir)
	if dir != "." {
		if err := x.root.MkdirAll(dir, 0o700); err != nil {
			return nil, "", unsafeOrRaw(x.root, m, err)
		}
	}
	f, err := x.root.Open(dir)
	if err != nil {
		return nil, "", unsafeOrRaw(x.root, m, err)
	}
	return f, base, nil
}

// clearForReplace applies the overwrite policy to a node that cannot be
// written over in place (a link, a pipe, a device): it reports a skip, or
// removes what is there.
func (x *extraction) clearForReplace(m *format.Member) (bool, error) {
	skip, err := shouldSkip(x.root, m.Path, m.MTimeNanos, x.cfg.Overwrite)
	if err != nil {
		return false, unsafeOrRaw(x.root, m, err)
	}
	if skip {
		return true, nil
	}
	// Only "does not exist" means that nothing is there. Another error, an
	// EIO say, says nothing about what is there.
	_, err = x.root.Lstat(m.Path)
	switch {
	case err == nil:
		if err := x.root.Remove(m.Path); err != nil {
			return false, fmt.Errorf("replacing %s: %w", m.Path, err)
		}
	case !errors.Is(err, fs.ErrNotExist):
		return false, fmt.Errorf("replacing %s: %w", m.Path, err)
	}
	return false, nil
}

// writeSpecial creates a pipe or a device node and applies its metadata. On a
// UNIX-like platform, it does so in a private directory and then renames the
// node into place (stage_unix.go). Elsewhere, no node of this type can be
// made, and the member is skipped (stage_other.go).
func (x *extraction) writeSpecial(m *format.Member, create func(dir *os.File, base string) error) (bool, error) {
	if skip, err := x.clearForReplace(m); err != nil || skip {
		return skip, err
	}
	return x.placeNode(m, false, create)
}

// writeSymlink recreates a link, target verbatim, and restores the link's own
// owner and times without touching what it points at. On a UNIX-like
// platform, the link is made in a private directory, and renamed into place
// after its metadata is set (stage_unix.go). Windows sets it by name
// (stage_other.go).
func (x *extraction) writeSymlink(m *format.Member) (bool, error) {
	if skip, err := x.clearForReplace(m); err != nil || skip {
		return skip, err
	}
	return x.placeSymlink(m)
}

// extractFiles writes regular files in parallel.
//
// The files of one directory go to one worker (sortByDirectory, directoryJobs),
// so that the workers mostly do not contend on the lock that the kernel takes
// on a directory for each create and rename. Only the parts of a split
// directory still do. One channel operation serves a whole job: a
// directory, a pack of small directories, or one part of a large directory.
// Every worker reads its own byte ranges with ReadAt, and writes through a
// directory that it opened from the shared os.Root; both are safe for
// concurrent use, so there is no shared file offset and no lock on the hot
// path.
func (x *extraction) extractFiles(files []*format.Member) error {
	slots := x.cfg.Workers
	if slots < 1 {
		slots = runtime.GOMAXPROCS(0)
	}
	// The copy is made before limitHeap reads the heap, so that the limit
	// counts it.
	files = sortByDirectory(files)
	per := x.r.workerMemory(files, x.r.Owner)
	slots = boundByMemory(slots, per, x.cfg.MemoryLimit)
	if slots < 1 || len(files) == 0 {
		return nil
	}
	updateHeap, restoreHeap := limitHeap(x.cfg.MemoryLimit, slots, per, x.r.bufHeld.Load)
	defer restoreHeap()
	// A worker holds a slot. The slots that no worker holds go to the members
	// of several chunks, which decode their chunks with them (slotPool).
	workers := min(slots, len(files))
	pool := newRunPool(&x.r.bufHeld, slots, slots-workers)
	defer pool.drain()

	var (
		wg       sync.WaitGroup
		firstErr error
		errMu    sync.Mutex
		stop     atomic.Bool
	)
	jobs := make(chan []*format.Member, workers)

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := x.newFileWorker()
			w.set.pool = pool
			defer pool.release(w.set)
			defer w.close()
			for batch := range jobs {
				for _, m := range batch {
					if stop.Load() {
						break
					}
					skipped, err := w.extractFile(m, m.Path)
					if !x.record(m, skipped, err) {
						stop.Store(true)
						errMu.Lock()
						if firstErr == nil {
							firstErr = err
						}
						errMu.Unlock()
					}
				}
			}
		}()
	}

	for job := range directoryJobs(files, workers) {
		if stop.Load() {
			break
		}
		updateHeap()
		jobs <- job
	}
	close(jobs)
	wg.Wait()
	return firstErr
}

// The limits of a job that holds small directories: enough files that the
// channel costs little, and little enough content that the work stays
// balanced.
const (
	packFiles = 32
	packBytes = 1 << 20
)

// splitParts is how many parts of a directory that is split go to each
// worker, about. More parts balance the load better, and fewer keep the
// workers from contending on the directory.
const splitParts = 4

// dirOf is the parent directory of a path, without a copy.
func dirOf(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[:i]
	}
	return ""
}

// sortByDirectory returns a copy of files in which the files of one
// directory are together, in their old order. The sorted order of paths does
// not keep a directory together (a/b.txt, a/b/c, a/c.txt).
func sortByDirectory(files []*format.Member) []*format.Member {
	sorted := slices.Clone(files)
	slices.SortStableFunc(sorted, func(a, b *format.Member) int {
		return strings.Compare(dirOf(a.Path), dirOf(b.Path))
	})
	return sorted
}

// directoryJobs cuts files, as sortByDirectory returns them, into jobs of
// sub-slices of it, for workers:
//   - A directory that holds more than 1/workers of the files, or of the
//     bytes, is cut into parts of about 1/(splitParts*workers) of them.
//   - Other directories are one job each, or consecutive ones are packed into
//     one job of at most packFiles files and packBytes bytes (and of at most a
//     part, so that a small run still has a job for each worker).
func directoryJobs(files []*format.Member, workers int) iter.Seq[[]*format.Member] {
	return func(yield func([]*format.Member) bool) {
		var total uint64
		for _, m := range files {
			total += m.Size
		}
		n, w := uint64(len(files)), uint64(max(workers, 1))
		partFiles := max(1, int((n+splitParts*w-1)/(splitParts*w)))
		partBytes := max(1, (total+splitParts*w-1)/(splitParts*w))
		packLimitFiles := min(packFiles, partFiles)
		packLimitBytes := min(packBytes, partBytes)

		packStart := 0 // the start of the job that is being packed
		var packSize uint64
		for i := 0; i < len(files); {
			dir := dirOf(files[i].Path)
			end, size := i, uint64(0)
			for end < len(files) && dirOf(files[end].Path) == dir {
				size += files[end].Size
				end++
			}
			count := end - i
			switch {
			case uint64(count)*w > n || size*w > total:
				// Large: flush what is packed, then cut it into parts.
				if packStart < i && !yield(files[packStart:i:i]) {
					return
				}
				start, psize := i, uint64(0)
				for k := i; k < end; k++ {
					psize += files[k].Size
					if k+1-start >= partFiles || psize >= partBytes {
						if !yield(files[start : k+1 : k+1]) {
							return
						}
						start, psize = k+1, 0
					}
				}
				if start < end && !yield(files[start:end:end]) {
					return
				}
				packStart, packSize = end, 0
			case count > packLimitFiles || size > packLimitBytes:
				// Too big to pack, small enough to keep whole.
				if packStart < i && !yield(files[packStart:i:i]) {
					return
				}
				if !yield(files[i:end:end]) {
					return
				}
				packStart, packSize = end, 0
			default:
				if i-packStart+count > packLimitFiles || packSize+size > packLimitBytes {
					if !yield(files[packStart:i:i]) {
						return
					}
					packStart, packSize = i, 0
				}
				packSize += size
			}
			i = end
		}
		if packStart < len(files) {
			yield(files[packStart:])
		}
	}
}

// fileWorker is what one goroutine keeps while it writes regular files: the
// directory it writes into, open as an os.Root of its own, and its decoders.
//
// An operation through the destination's os.Root resolves the whole path, one
// component at a time, and each file took five of them: a MkdirAll of its
// directory, an lstat, the open, the times and the rename. For 20000 small
// files, those lookups were most of the time. A root opened on the directory
// takes each of them with one name. It is opened through the destination's
// root, so it is inside the destination as well.
type fileWorker struct {
	x    *extraction
	name string  // the directory held, relative to the destination
	dir  destDir // that directory, or nil
	set  *decoderSet
}

func (x *extraction) newFileWorker() *fileWorker {
	return &fileWorker{x: x, set: x.r.newDecoderSet()}
}

func (w *fileWorker) close() {
	if w.dir != nil {
		w.dir.Close()
		w.dir = nil
	}
	w.set.close()
}

// in returns the directory name, opened through the destination's root, and
// creates it first when it does not exist. m is the member, for the error.
func (w *fileWorker) in(m *format.Member, name string) (destDir, error) {
	if w.dir != nil && w.name == name {
		return w.dir, nil
	}
	if w.dir != nil {
		w.dir.Close()
		w.dir = nil
	}
	dir, err := w.x.root.OpenRoot(name)
	if errors.Is(err, fs.ErrNotExist) {
		if err = w.x.root.MkdirAll(name, 0o700); err == nil {
			dir, err = w.x.root.OpenRoot(name)
		}
	}
	if err != nil {
		return nil, unsafeOrRaw(w.x.root, m, err)
	}
	w.dir, w.name = dir, name
	return dir, nil
}

// extractFile writes one regular member's content under target, which is its
// own path, or a hardlink's path when the target member was not extracted.
func (w *fileWorker) extractFile(m *format.Member, target string) (bool, error) {
	x := w.x
	placed := *m
	placed.Path = target
	if err := checkPath(&placed); err != nil {
		return false, err
	}

	name, base := path.Split(target)
	dir, err := w.in(&placed, path.Clean(name))
	if err != nil {
		return false, err
	}
	skip, err := shouldSkip(dir, base, m.MTimeNanos, x.cfg.Overwrite)
	if err != nil {
		return false, unsafeOrRaw(x.root, &placed, err)
	}
	if skip {
		return true, nil
	}
	if err := w.writeFile(dir, m, base, target); err != nil {
		return false, err
	}

	// The first path to receive this content is what later hardlinks link
	// to. That is the member's own path, or - when the member itself was not
	// selected - the first of its hardlinks, so that the other names become
	// links to that copy rather than copies of their own.
	x.mu.Lock()
	if _, done := x.extracted[m.ID]; !done {
		x.extracted[m.ID] = target
	}
	x.mu.Unlock()
	return false, nil
}

// writeFile writes content through a temporary file, renamed into place only
// once its digest has verified.
//
// Writing to the destination directly would mean a member that fails part way
// through has already destroyed whatever was there. Owner, extended
// attributes, mode and times all go on the temporary file before the rename,
// so the file never exists under its real name with the wrong ones - in
// particular never briefly readable by someone its final mode excludes. The
// owner goes first: chown clears setuid, so the mode has to follow it.
//
// dir is the directory that holds target, and base is target's name in it.
func (w *fileWorker) writeFile(dir destDir, m *format.Member, base, target string) error {
	x := w.x
	tmp, err := tempName(base)
	if err != nil {
		return err
	}
	placed := *m
	placed.Path = target

	f, err := dir.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return unsafeOrRaw(x.root, &placed, err)
	}
	cleanup := func() { dir.Remove(tmp) }

	var dst io.Writer = f
	if len(m.Sparse) > 0 {
		dst = &sparseWriter{f: f, segs: m.Sparse}
	}
	if err := x.r.writeMember(m, countWriter(dst, progressOf(x.cfg.Reporter)), w.set, nil); err != nil {
		f.Close()
		cleanup()
		return err
	}
	if len(m.Sparse) > 0 {
		// The holes are whatever the data does not cover, up to the logical
		// size, which truncation extends to without writing.
		if err := f.Truncate(int64(m.Size)); err != nil {
			f.Close()
			cleanup()
			return fmt.Errorf("sizing %s: %w", target, err)
		}
	}

	// The owner comes first. Linux removes security.capability when the
	// owner changes, and chmod after it restores setuid and setgid, which a
	// chown clears too (doc/Security_Audit_Pass_2.eml, finding 34).
	steps := []func() error{
		func() error { return x.applyOwner(m, func(uid, gid int) error { return f.Chown(uid, gid) }) },
		func() error { return x.applyXattrs(m, f.file(), target) },
		func() error { return f.Chmod(x.mode(m)) },
	}
	for _, step := range steps {
		if err := step(); err != nil {
			f.Close()
			cleanup()
			return fmt.Errorf("%s: %w", target, err)
		}
	}
	if err := f.Close(); err != nil {
		cleanup()
		return fmt.Errorf("closing %s: %w", tmp, err)
	}

	mtime := time.Unix(0, m.MTimeNanos)
	if err := dir.Chtimes(tmp, time.Unix(0, x.atime(m)), mtime); err != nil {
		cleanup()
		return fmt.Errorf("setting times of %s: %w", target, err)
	}
	if err := dir.Rename(tmp, base); err != nil {
		cleanup()
		return fmt.Errorf("renaming %s into place: %w", tmp, err)
	}
	return nil
}

// extractHardlink links a member to its target. When the target was not
// extracted in this run - excluded by a pattern, say - the first such link
// gets the target's content instead, so that asking for one name of a file
// always produces the file. Later links to the same target link to it.
func (x *extraction) extractHardlink(w *fileWorker, m *format.Member, byID map[uint64]*format.Member) (bool, error) {
	if err := checkPath(m); err != nil {
		return false, err
	}
	target, ok := byID[m.HardlinkTo]
	if !ok {
		return false, fmt.Errorf("%w: hardlink %q names member %d, which is not in the archive",
			format.ErrCorruptIndex, m.Path, m.HardlinkTo)
	}

	x.mu.Lock()
	written, linked := x.extracted[target.ID]
	x.mu.Unlock()

	if !linked {
		return w.extractFile(target, m.Path)
	}

	if skip, err := x.clearForReplace(m); err != nil || skip {
		return skip, err
	}
	if dir := path.Dir(m.Path); dir != "." {
		if err := x.root.MkdirAll(dir, 0o700); err != nil {
			return false, unsafeOrRaw(x.root, m, err)
		}
	}
	if err := x.root.Link(written, m.Path); err != nil {
		return false, unsafeOrRaw(x.root, m, err)
	}
	return false, nil
}

// finishDirs applies directory metadata, deepest first. A directory whose
// metadata fails is one failed member: under --keep-going the pass goes on
// to the others, which would otherwise keep their private mode of 0700.
func (x *extraction) finishDirs(dirs []*format.Member) error {
	sort.Slice(dirs, func(i, j int) bool { return dirs[i].Path > dirs[j].Path })

	for _, m := range dirs {
		if err := x.finishDir(m); err != nil && !x.recordLateFailure(err) {
			return err
		}
	}
	return nil
}

// finishDir applies one directory's owner, xattrs, mode and times, in the
// order of a file (extractFile).
func (x *extraction) finishDir(m *format.Member) error {
	d, err := x.root.Open(m.Path)
	if err != nil {
		return fmt.Errorf("opening %s: %w", m.Path, err)
	}
	err = x.applyOwner(m, func(uid, gid int) error { return d.Chown(uid, gid) })
	if err == nil {
		err = x.applyXattrs(m, d.file(), m.Path)
	}
	if err == nil {
		err = d.Chmod(x.mode(m))
	}
	d.Close()
	if err != nil {
		return fmt.Errorf("%s: %w", m.Path, err)
	}
	if err := x.root.Chtimes(m.Path, time.Unix(0, x.atime(m)), time.Unix(0, m.MTimeNanos)); err != nil {
		return fmt.Errorf("setting times of %s: %w", m.Path, err)
	}
	return nil
}

// applyOwner restores ownership when --preserve-owner asked for it and the
// archive recorded it. The name wins over the number when the name exists
// here, as in tar: uid 1000 on one machine is rarely the same person on
// another, and "alice" usually is.
func (x *extraction) applyOwner(m *format.Member, chown func(uid, gid int) error) error {
	if !x.cfg.Restore.Owner || m.UID == nil || m.GID == nil {
		return nil
	}
	uid := x.names.ResolveUser(m.Uname, *m.UID)
	gid := x.names.ResolveGroup(m.Gname, *m.GID)
	if err := chown(int(uid), int(gid)); err != nil {
		return fmt.Errorf("setting the owner: %w", err)
	}
	return nil
}

// applyXattrs sets the recorded extended attributes the policy allows.
//
// User attributes and names with no namespace (every name from macOS) are
// restored by default. An ACL can give other users access, as a mode can, so
// it is restored as root or with -p. security.*, trusted.* and the rest of
// system.* are restored only as root and with -p: security.capability gives
// a program privilege, as setuid does, and security.selinux chooses its
// label (doc/Security_Audit.eml, finding 1). A name that the destination does not take - a macOS
// name on Linux, or any name on a filesystem without extended attributes -
// is counted for the one notice at the end of the run, not failed member by
// member (doc/design.eml 7.7).
func (x *extraction) applyXattrs(m *format.Member, f *os.File, where string) error {
	if len(m.Xattrs) == 0 {
		return nil
	}
	names := make([]string, 0, len(m.Xattrs))
	for name := range m.Xattrs {
		names = append(names, name)
	}
	sort.Strings(names) // a stable order, so failures are reproducible

	root := meta.IsRoot()
	for _, name := range names {
		switch xattrPolicy(meta.ClassifyXattr(name), x.cfg.Restore, root) {
		case xattrSkip:
			continue
		case xattrWithhold:
			x.withhold()
			continue
		}
		if err := setXattr(f, name, m.Xattrs[name]); err != nil {
			if errors.Is(err, meta.ErrRefused) {
				x.mu.Lock()
				x.refused[name]++
				x.mu.Unlock()
				continue
			}
			return fmt.Errorf("%s: %w", where, err)
		}
	}
	return nil
}

// The decisions of xattrPolicy.
const (
	xattrRestore  = iota
	xattrSkip     // an option says no, or the process cannot
	xattrWithhold // -p would restore it; counted for the notice
)

// xattrPolicy decides what happens to one extended attribute on extraction
// (doc/design.eml 7.7). It is a function of its own so that the rule can be
// tested for root without root.
func xattrPolicy(class meta.XattrClass, o RestoreOptions, root bool) int {
	switch class {
	case meta.XattrACL:
		switch {
		case o.NoACLs:
			return xattrSkip
		case !o.Permissions && !root:
			return xattrWithhold
		}
	case meta.XattrPrivileged:
		switch {
		case o.NoXattrs || !root:
			return xattrSkip
		case !o.Permissions:
			return xattrWithhold
		}
	default:
		if o.NoXattrs {
			return xattrSkip
		}
	}
	return xattrRestore
}

// atime returns the access time to restore: the recorded one, or the
// modification time when none was recorded.
func (x *extraction) atime(m *format.Member) int64 {
	if m.ATimeNanos != 0 {
		return m.ATimeNanos
	}
	return m.MTimeNanos
}

// applyTimes sets atime and mtime on a node that is not a symbolic link.
func (x *extraction) applyTimes(m *format.Member) error {
	if err := x.root.Chtimes(m.Path, time.Unix(0, x.atime(m)), time.Unix(0, m.MTimeNanos)); err != nil {
		return fmt.Errorf("setting times of %s: %w", m.Path, err)
	}
	return nil
}

// sparseWriter places a sparse member's data stream at the offsets its map
// gives. The stream is the data segments back to back, which is what the
// archive stores (doc/design.eml 5.1).
type sparseWriter struct {
	f    io.WriterAt
	segs []format.SparseSegment
	i    int    // the segment being filled
	done uint64 // bytes written into it
}

func (s *sparseWriter) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		if s.i >= len(s.segs) {
			return written, fmt.Errorf("%w: more data than the sparse map describes", format.ErrCorruptIndex)
		}
		seg := s.segs[s.i]
		n := min(uint64(len(p)), seg.Length-s.done)
		if _, err := s.f.WriteAt(p[:n], int64(seg.Offset+s.done)); err != nil {
			return written, err
		}
		written += int(n)
		p = p[n:]
		s.done += n
		if s.done == seg.Length {
			s.i++
			s.done = 0
		}
	}
	return written, nil
}

// holeExpander writes a sparse member to a stream, with the holes as zeroes.
// A pipe has no holes, so -O gets the file as it reads.
type holeExpander struct {
	w    io.Writer
	segs []format.SparseSegment
	size uint64
	i    int
	done uint64 // bytes of the current segment written
	pos  uint64 // logical position reached in the output
}

func (h *holeExpander) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		if h.i >= len(h.segs) {
			return written, fmt.Errorf("%w: more data than the sparse map describes", format.ErrCorruptIndex)
		}
		seg := h.segs[h.i]
		if err := h.zeroTo(seg.Offset + h.done); err != nil {
			return written, err
		}
		n := min(uint64(len(p)), seg.Length-h.done)
		if _, err := h.w.Write(p[:n]); err != nil {
			return written, err
		}
		written += int(n)
		p = p[n:]
		h.done += n
		h.pos += n
		if h.done == seg.Length {
			h.i++
			h.done = 0
		}
	}
	return written, nil
}

// Finish writes the trailing hole.
func (h *holeExpander) Finish() error { return h.zeroTo(h.size) }

var zeroes = make([]byte, 64<<10)

func (h *holeExpander) zeroTo(end uint64) error {
	for h.pos < end {
		n := min(end-h.pos, uint64(len(zeroes)))
		if _, err := h.w.Write(zeroes[:n]); err != nil {
			return err
		}
		h.pos += n
	}
	return nil
}

// extractToStdout writes content, in member order, to one stream. A hardlink
// writes its target's content; a sparse member writes its holes as zeroes.
func extractToStdout(r *Reader, members []format.Member, byID map[uint64]*format.Member, cfg ExtractConfig) (Stats, error) {
	var stats Stats

	// The members come one after the other, so the main goroutine holds one
	// slot, and the members of several chunks decode their chunks with the
	// others (slotPool).
	slots := cfg.Workers
	if slots < 1 {
		slots = runtime.GOMAXPROCS(0)
	}
	var withContent []*format.Member
	for i := range members {
		m := &members[i]
		if m.Type == format.TypeHardlink {
			m = byID[m.HardlinkTo]
		}
		if m != nil && m.Type.HasPayload() {
			withContent = append(withContent, m)
		}
	}
	per := r.workerMemory(withContent, r.Owner)
	slots = boundByMemory(slots, per, cfg.MemoryLimit)
	updateHeap, restoreHeap := limitHeap(cfg.MemoryLimit, slots, per, r.bufHeld.Load)
	defer restoreHeap()
	set := r.newDecoderSet()
	defer set.close()
	set.pool = newRunPool(&r.bufHeld, slots, slots-1)
	defer set.pool.drain()
	defer set.dropBuffers()

	for i := range members {
		m := &members[i]
		content := m
		if m.Type == format.TypeHardlink {
			if content = byID[m.HardlinkTo]; content == nil {
				return stats, fmt.Errorf("%w: hardlink %q names a missing member", format.ErrCorruptIndex, m.Path)
			}
		}
		if !content.Type.HasPayload() {
			continue
		}

		updateHeap()
		var err error
		progress := progressOf(cfg.Reporter)
		if len(content.Sparse) > 0 {
			h := &holeExpander{w: cfg.ToStdout, segs: content.Sparse, size: content.Size}
			if err = r.writeMember(content, countWriter(h, progress), set, nil); err == nil {
				err = h.Finish()
			}
		} else {
			err = r.writeMember(content, countWriter(cfg.ToStdout, progress), set, nil)
		}
		if err != nil {
			stats.Failed++
			if cfg.KeepGoing {
				if cfg.Reporter != nil {
					cfg.Reporter.Warn("%v", err)
				}
				continue
			}
			return stats, err
		}
		stats.Members++
		stats.Bytes += content.Size
		if cfg.Reporter != nil {
			cfg.Reporter.Member(m)
		}
	}
	return stats, nil
}

// workerMemory is what one worker holds at most to decode the members: the
// chunk as read, the chunk as decoded, and what the decoder holds while it
// runs (codec.DecodeMemory), for the largest chunk of each codec. A sealed
// chunk is opened in place, so it needs no third buffer. A member that
// shares content decodes the chunks of its owner. The estimate counted the
// two buffers alone, and an xz decoder holds a third, its dictionary
// (doc/Security_Audit_Pass_2.eml, finding 24).
func (r *Reader) workerMemory(members []*format.Member, owner func(*format.Member) *format.Member) int64 {
	var most int64
	for _, m := range members {
		if o := owner(m); o != nil {
			m = o
		}
		if m.ChunkSize <= 0 {
			continue
		}
		// A codec that the index does not have stops the decode, so the
		// default estimate is enough for it.
		name, _ := r.CodecName(m)
		most = max(most, 2*int64(m.ChunkSize)+codec.DecodeMemory(name, int(m.ChunkSize)))
	}
	return most
}

// setMemoryLimit is debug.SetMemoryLimit. A test records the calls.
var setMemoryLimit = debug.SetMemoryLimit

// limitHeap sets the soft memory limit of the Go runtime for a decode by
// workers workers that each hold perWorker bytes, and returns the function
// that sets the limit back. It does nothing when GOMEMLIMIT sets a limit.
//
// With no soft limit, the runtime lets the heap grow to twice its live size
// before it collects. A decode makes buffers of the chunk size, and xz makes a
// new dictionary for each chunk, so a decode used up to 2.6 times the
// limit (doc/Security_Audit_Pass_2.eml, finding 24). The soft limit is the
// memory in use at the start, which holds the index, and then what the
// workers need: the limit, or more when one worker needs more. A soft limit
// of the bare --memory-limit would make the collector run all the time for an
// archive whose index alone is near it.
//
// With no --memory-limit, the soft limit is the memory in use at the start,
// what the workers need, and a headroom (decodeHeadroom). The live heap of a
// run can grow while it runs: the index of a decode, or the data of
// --diff-extract, has an entry for each member. A limit that the live heap
// has passed makes the collector run all the time (see limitHeapFollowing).
// So update, which the caller calls from one goroutine only, raises the limit
// to the live heap plus the headroom. It reads the live heap once in
// decodeFollowEvery calls, and the limit does not go down. held returns the
// bytes of the chunk buffers that the workers hold now (Reader.bufHeld). They
// are in the live heap, so the headroom counts only what is live beyond them.
// With --memory-limit, update does nothing: that limit is fixed.
func limitHeap(limit int64, workers int, perWorker int64, held func() int64) (update, restore func()) {
	if os.Getenv("GOMEMLIMIT") != "" {
		return func() {}, func() {}
	}
	need := int64(workers) * perWorker
	if limit > 0 {
		prev := setMemoryLimit(memoryInUse() + max(limit, need))
		return func() {}, func() { setMemoryLimit(prev) }
	}
	cur := memoryInUse() + need + decodeHeadroom(need, 0, 0)
	prev := setMemoryLimit(cur)
	calls := 0
	update = func() {
		if calls++; calls%decodeFollowEvery != 0 {
			return
		}
		live, ok := liveHeap()
		if !ok {
			return
		}
		if want := live + decodeHeadroom(need, live, held()); want > cur {
			cur = want
			setMemoryLimit(cur)
		}
	}
	return update, func() { setMemoryLimit(prev) }
}

// decodeFollowEvery is how many calls of the update of limitHeap make one
// reading of the live heap. A test sets it to 1.
var decodeFollowEvery = 16

// decodeHeadroom is the room that the soft limit of a decode with no
// --memory-limit has above the live heap, or above the start for live 0. The
// chunk buffers of the workers have a fixed size and are used again, so they
// need a quarter of what the workers need (need). The data that grows with
// the number of members is what is live beyond the buffers that are held
// (held), and it has as much room as it holds, as the runtime gives with no
// soft limit: less made the collector run more often, and took more CPU.
// The estimate need is not used for that, because it comes from the largest
// chunk, and workers of small files hold much less. At least 64 MiB.
func decodeHeadroom(need, live, held int64) int64 {
	return max(need/4, live-held, 64<<20)
}

// memoryInUse is the memory that the runtime holds and has not given back to
// the system. The free pages go back to the OS first: Argon2id leaves 256 MiB
// or more of them, and the runtime counts them as in use until then.
func memoryInUse() int64 {
	debug.FreeOSMemory()
	s := []metrics.Sample{{Name: "/memory/classes/total:bytes"}, {Name: "/memory/classes/heap/released:bytes"}}
	metrics.Read(s)
	return int64(s[0].Value.Uint64() - s[1].Value.Uint64())
}

// followEvery is how many calls of the update of limitHeapFollowing make one
// reading of the live heap. A test sets it to 1.
var followEvery = 1024

// liveHeap reads the live heap, in bytes, or false when the runtime has no
// such metric. A test replaces it.
var liveHeap = func() (int64, bool) {
	sample := []metrics.Sample{{Name: "/gc/heap/live:bytes"}}
	metrics.Read(sample)
	if sample[0].Value.Kind() != metrics.KindUint64 {
		return 0, false
	}
	return int64(sample[0].Value.Uint64()), true
}

// limitHeapFollowing is limitHeap for a run that grows its own data: the
// index of a create has a member for each file, and the table of dedup an
// entry for each content. The limit is the memory in use at the start plus
// headroom, as for limitHeap, and update raises it to the live heap plus
// headroom when the live heap has grown past that. Then the buffers and the
// states always have headroom above what is live. A limit that the live heap
// has passed makes the collector run all the time: 300000 empty files with
// --memory-limit 64M took 6.3 s and 57 s of CPU, not 2.5 s and 4 s.
//
// held is the memory of the states that are made already (nil: none). They
// are in the live heap, so update does not count them again in the
// headroom: with 24 states of 42 MB, the limit would be 1 GB above what a
// create needs. The limit does not go down. update reads the live heap once
// in followEvery calls, so a caller can call it for each member. A caller
// calls update from one goroutine only. restore sets the limit back. With no
// headroom, or with GOMEMLIMIT set, both do nothing. The limit has a quarter
// more than headroom, at most 64 MiB, for what the budget does not count.
func limitHeapFollowing(headroom int64, held func() int64) (update, restore func()) {
	if headroom <= 0 || os.Getenv("GOMEMLIMIT") != "" {
		return func() {}, func() {}
	}
	// A quarter more than the buffers and the states hold, but at most
	// 64 MiB: the output of the encoders, the spool and the readers are
	// outside the budget, and a limit that is just what they need makes the
	// collector run often.
	base := headroom
	headroom += min(headroom/4, 64<<20)
	cur := memoryInUse() + headroom
	prev := setMemoryLimit(cur)
	calls := 0
	update = func() {
		if calls++; calls%followEvery != 0 {
			return
		}
		live, ok := liveHeap()
		if !ok {
			return
		}
		want := live + headroom
		if held != nil {
			want -= min(held(), base)
		}
		if want > cur {
			cur = want
			setMemoryLimit(cur)
		}
	}
	return update, func() { setMemoryLimit(prev) }
}

// boundByMemory limits the worker count by perWorker, what each worker
// allocates at most (workerMemory).
//
// Every worker decodes into a buffer of its member's chunk size, and that
// number comes from the index. It is capped at format.MaxChunkSize, but a cap
// of 256 MiB times 64 workers is still 16 GiB, so the archive's own figures
// decide how many workers are affordable rather than the flag alone
// (doc/design.eml 8.3).
func boundByMemory(workers int, perWorker, limit int64) int {
	if perWorker <= 0 {
		return workers
	}
	if limit <= 0 {
		limit = defaultExtractBudget()
	}
	affordable := int(limit / perWorker)
	if affordable < 1 {
		affordable = 1
	}
	return min(workers, affordable)
}

// defaultExtractBudget is what extraction may use when no limit was given.
func defaultExtractBudget() int64 { return defaultExtractBudgetOn(totalMemory()) }

// defaultExtractBudgetOn is defaultExtractBudget for a given amount of RAM,
// so that the rule can be tested on any machine. 0 is RAM that this platform
// cannot measure.
func defaultExtractBudgetOn(ram int64) int64 {
	if ram > 0 {
		return ram / 4
	}
	return 512 << 20
}

// tempName returns a sibling name for the in-progress copy of a member. It
// stays in the same directory so the rename cannot cross a filesystem, and
// carries random bytes so that two workers, or two runs, never collide.
func tempName(memberPath string) (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generating a temporary name: %w", err)
	}
	dir, base := path.Split(memberPath)
	name := fmt.Sprintf(".eictar-part-%s-%x", base, b)
	// Keep the name within what a filesystem will accept.
	if len(name) > 200 {
		name = name[:180] + fmt.Sprintf("-%x", b)
	}
	return path.Join(dir, name), nil
}

// lstater is the part of a directory that shouldSkip and unsafeOrRaw use: an
// *os.Root, or a destDir.
type lstater interface {
	Lstat(name string) (fs.FileInfo, error)
}

// shouldSkip applies the overwrite policy to name in root, for a member with
// the modification time mtime. The caller reports an error with the member's
// path.
func shouldSkip(root lstater, name string, mtime int64, policy OverwritePolicy) (bool, error) {
	fi, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	switch policy {
	case OverwriteNever:
		return true, nil
	case OverwriteNewer:
		return !time.Unix(0, mtime).After(fi.ModTime()), nil
	default:
		return false, nil
	}
}

// unsafeOrRaw decides whether a failed operation was an escape attempt.
//
// os.Root reports an escape with an unexported error, so rather than matching
// its text, this walks the member's own parent components: if any of them is a
// symbolic link, the archive was trying to write through it, and that is worth
// naming precisely. The check runs only on the failure path.
func unsafeOrRaw(root lstater, m *format.Member, err error) error {
	dir := path.Dir(m.Path)
	for dir != "." && dir != "/" && dir != "" {
		if fi, lerr := root.Lstat(dir); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: member %q would be written through the symbolic link %q",
				fsutil.ErrUnsafePath, m.Path, dir)
		}
		dir = path.Dir(dir)
	}
	return fmt.Errorf("extracting %s: %w", m.Path, err)
}
