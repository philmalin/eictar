package archive

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"

	"github.com/philmalin/eictar/src/internal/codec"
	"github.com/philmalin/eictar/src/internal/crypt"
	"github.com/philmalin/eictar/src/internal/format"
	"github.com/philmalin/eictar/src/internal/fsutil"
	"github.com/philmalin/eictar/src/internal/pipeline"
)

// Reporter receives progress and warnings. A nil Reporter is silent.
type Reporter interface {
	// Member is called as each member is processed, for -v.
	Member(m *format.Member)
	// Warn reports a recoverable problem, such as a skipped member under
	// --keep-going, or the one-shot notice that leading slashes were removed.
	Warn(format string, args ...any)
}

// Stats summarise a completed operation.
type Stats struct {
	Members int    // members actually written
	Bytes   uint64 // plaintext bytes of those members
	Failed  int
	Skipped int // left alone by the overwrite or conflict policy

	Unchanged int // found up to date by -u
	Replaced  int // live members that this run tombstoned
	// Collided counts the members left out because a later member has the
	// same path: after --strip-components (doc/design.eml 10.14), or on
	// Windows without case (dropCollisions).
	Collided int
}

// CreateConfig drives archive creation.
type CreateConfig struct {
	Archive string
	Paths   []string
	Options Options
	BaseDir string // resolve Paths relative to this directory; "" means the current one
	// Dereference is -h: archive what a symlink points at, not the link.
	Dereference bool
	KeepGoing   bool
	Reporter    Reporter

	// Exclude lists patterns for --exclude and -X. An excluded directory is
	// not entered.
	Exclude []string
	// Regex is -R: only the walked paths that match are stored, and each
	// expression must match one (doc/design.eml 10.11). ExcludeRegex is
	// --exclude-regex, which works like Exclude.
	Regex        fsutil.Regexps
	ExcludeRegex fsutil.Regexps
	// OneFileSystem is --one-file-system: a mount point is recorded, empty.
	OneFileSystem bool
	// NoDedup is --no-dedup: each copy of the same content is stored in full
	// (doc/design.eml 4.3).
	NoDedup bool
	// Metadata selects which metadata is recorded.
	Metadata MetadataOptions

	// Encryption, when set, seals every member and authenticates the index.
	Encryption *EncryptionConfig
	// Workers is the number of compressing goroutines; 0 means GOMAXPROCS.
	Workers int
	// MemoryLimit bounds the bytes in flight; 0 picks a default from the
	// machine and the worker count.
	MemoryLimit int64
	// SpillThreshold is where a member's payload moves from memory to a
	// temporary file; 0 means DefaultSpillThreshold.
	SpillThreshold int64
}

// CreateArchive walks the given paths and writes them into a new archive.
//
// Regular files, directories and symbolic links are stored. Anything else -
// devices, sockets, named pipes - is refused rather than skipped silently: an
// archive that quietly omits what was asked for is worse than one that
// refuses to be written. --keep-going downgrades that to a warning.
func CreateArchive(cfg CreateConfig) (Stats, error) {
	var stats Stats

	// A path that is not there stops the run before the passphrase, the
	// archive file and the dictionary.
	if err := CheckPaths(cfg); err != nil {
		return stats, err
	}

	workers := cfg.Workers
	if workers < 1 {
		workers = runtime.GOMAXPROCS(0)
	}

	// The encoder is shared by every worker, so it has to be built knowing
	// how many there are, and how many of its states the memory holds.
	opts := cfg.Options
	opts.Concurrency = encoderSlots(opts, workers, cfg.MemoryLimit)
	if opts.Warn == nil && cfg.Reporter != nil {
		opts.Warn = cfg.Reporter.Warn
	}

	if cfg.Encryption != nil {
		if err := cfg.Encryption.apply(&opts); err != nil {
			return stats, err
		}
		defer opts.Keys.Zero()
	}

	w, err := Create(cfg.Archive, opts)
	if err != nil {
		return stats, err
	}
	if cfg.NoDedup {
		w.dedup = nil
	}
	w.memoryLimit = cfg.MemoryLimit
	if err := w.useDictionary(func(budget int) ([]sample, int, error) { return sampleTree(w, cfg, budget) }, warnOf(cfg.Reporter)); err != nil {
		err = withCleanup(err, w.Abort())
		return stats, err
	}

	stats, _, err = addPaths(w, cfg, workers, nil)
	if err != nil {
		// A failed create leaves no archive behind: a file with no trailer is
		// not readable, and leaving one invites someone to try.
		err = withCleanup(err, w.Abort())
		return stats, err
	}
	// A Close that fails removes the temporary file, by the same rule.
	return stats, w.Close()
}

// maxMemberElements is the most chunks, and the most data segments, of one
// member. Zero is the bound of the reader. A test gives a small one.
var maxMemberElements int

// builderStarted, when it is not nil, is called with the builder of addPaths
// after it starts. Only a test sets it.
var builderStarted func(*pipeline.Builder)

// addPaths walks cfg.Paths into w through the compression pipeline, and
// returns when the pipeline has drained. It neither closes nor aborts w: that
// is the caller's decision. prepare, when not nil, configures the capturer
// before the walk starts; append and update use it to install the conflict
// rules.
func addPaths(w *Writer, cfg CreateConfig, workers int, prepare func(*capturer)) (Stats, *capturer, error) {
	var stats Stats

	rep := cfg.Reporter
	guard := newWalkGuard(cfg, w.SameFile)

	spill := cfg.SpillThreshold
	if spill <= 0 {
		spill = DefaultSpillThreshold
	}

	// emitted is touched only by the pipeline's emitting goroutine, and read
	// only after Finish has waited for it.
	var emitted Stats

	states := w.statesMemory()
	budget := budgetFor(cfg.MemoryLimit, workers, w.chunkSize, states)
	update, restore := limitHeapFollowing(budget+states, w.statesHeld)
	defer restore()

	builder := pipeline.New(pipeline.Config{
		Workers:        workers,
		ChunkSize:      w.chunkSize,
		Budget:         pipeline.NewBudget(budget),
		SpillThreshold: spill,
		SpillDir:       filepath.Dir(cfg.Archive),
		Encoder:        w.Encoder(),
		Stored:         w.CodecRef() == format.NoCodec,
		MaxElements:    maxMemberElements,
		NewSealer:      w.newSealer,
		Emit: func(m *format.Member, payload io.WriterTo) error {
			if err := w.AppendMember(m, payload); err != nil {
				return err
			}
			update()
			emitted.Members++
			if m.Type.HasPayload() {
				emitted.Bytes += m.Size
			}
			if rep != nil {
				rep.Member(m)
			}
			return nil
		},
	})
	builder.Start()
	if builderStarted != nil {
		builderStarted(builder)
	}
	capture := newCapturer(w, builder, cfg.Metadata)
	capture.progress = progressOf(rep)
	capture.warn = func(f string, args ...any) {
		if rep != nil {
			rep.Warn(f, args...)
		}
	}
	if prepare != nil {
		prepare(capture)
	}

	visit := func(e entry) error {
		// Once the run has stopped, no entry can be added: read none, and
		// warn of none.
		if err := builder.Stopped(); err != nil {
			return err
		}
		if guard.skip(e) {
			return nil
		}

		return countOutcome(cfg, &stats, capture.submit(e))
	}

	walkErr := walkPaths(cfg, &stats, builder.Stopped, visit)

	// Finish drains the pool whatever happened, so that no goroutine is left
	// running and no spill file is left open.
	finishErr := builder.Finish()
	// A stopped run is the error of the run, not of the file that met it:
	// report that error alone, without the path of the file.
	if walkErr == nil || errors.Is(walkErr, pipeline.ErrStopped) {
		walkErr = finishErr
	}

	stats.Members = emitted.Members
	stats.Bytes = emitted.Bytes
	return stats, capture, walkErr
}

// countOutcome counts what happened to one entry, and returns the error that
// stops the walk, or nil to go on.
func countOutcome(cfg CreateConfig, stats *Stats, err error) error {
	// The run has stopped, as when the archive cannot be written. The entry
	// did not fail, and no later entry can be added: end the walk, whatever
	// --keep-going says. The error is reported once, by the caller.
	if errors.Is(err, pipeline.ErrStopped) {
		return err
	}
	if errors.Is(err, errUnchanged) {
		stats.Unchanged++
		return nil
	}
	var skipped *errSkipped
	if errors.As(err, &skipped) {
		stats.Skipped++
		if cfg.Reporter != nil {
			cfg.Reporter.Warn("%v", skipped)
		}
		return nil
	}
	// A conflict under --on-conflict=error stops the run whatever
	// --keep-going says: the user asked for the archive to stay as it was.
	if err != nil && !errors.Is(err, ErrConflict) {
		stats.Failed++
		if cfg.KeepGoing {
			if cfg.Reporter != nil {
				cfg.Reporter.Warn("%v", err)
			}
			return nil
		}
	}
	return err
}

// walkGuard leaves the archive itself out of a walk, and warns once when a
// leading "/" or ".." is removed from a member name.
//
// The file being written exists before the walk, so a walk that reaches it
// would archive the file into itself - reading bytes it is still writing,
// and growing without bound. tar has the same guard. The comparison is by
// inode, so it holds through a symlink or a different spelling of the same
// path. For a create, the old archive at the path is a different inode, and
// it is skipped as well.
type walkGuard struct {
	rep         Reporter
	isOutput    func(os.FileInfo) bool // the file being written, or nil
	old         os.FileInfo            // the archive at the path, or nil
	warnedSelf  bool
	warnedStrip bool
}

func newWalkGuard(cfg CreateConfig, isOutput func(os.FileInfo) bool) *walkGuard {
	g := &walkGuard{rep: cfg.Reporter, isOutput: isOutput}
	if fi, err := os.Stat(cfg.Archive); err == nil {
		g.old = fi
	}
	return g
}

// skip reports whether e is the archive, and so is left out.
func (g *walkGuard) skip(e entry) bool {
	// Both the file being written and the one it replaces: a create writes
	// to a temporary file, and the old archive at the path would otherwise
	// go into the new one.
	if (g.isOutput != nil && g.isOutput(e.Info)) || (g.old != nil && os.SameFile(e.Info, g.old)) {
		if !g.warnedSelf {
			g.warnedSelf = true
			if g.rep != nil {
				g.rep.Warn("%s is the archive being written; not archiving it", e.Src)
			}
		}
		return true
	}
	if e.Stripped && !g.warnedStrip {
		g.warnedStrip = true
		if g.rep != nil {
			g.rep.Warn("removing leading '/', '..' or drive from member names")
		}
	}
	return false
}

// walkPaths walks cfg.Paths with the walk options of cfg, and calls visit
// for each entry. An entry that the walk cannot read fails as one member, as
// a file that cannot be opened does (doc/design.eml 10.4): it counts in
// stats.Failed, and stops the walk unless cfg.KeepGoing. stopped, when it is
// not nil, tells that the run has stopped: the error is then the error of the
// walk, and counts for nothing.
func walkPaths(cfg CreateConfig, stats *Stats, stopped func() error, visit func(entry) error) error {
	wk := newWalker(walkOptions{
		baseDir:       cfg.BaseDir,
		dereference:   cfg.Dereference,
		exclude:       cfg.Exclude,
		regex:         cfg.Regex,
		excludeRegex:  cfg.ExcludeRegex,
		oneFileSystem: cfg.OneFileSystem,
		onError: func(src string, err error) error {
			if stopped != nil {
				if serr := stopped(); serr != nil {
					return serr
				}
			}
			stats.Failed++
			if !cfg.KeepGoing {
				return err
			}
			if cfg.Reporter != nil {
				cfg.Reporter.Warn("%v", err)
			}
			return nil
		},
	}, visit)
	for _, p := range cfg.Paths {
		if err := wk.Walk(p); err != nil {
			return err
		}
	}
	return wk.unmatched()
}

// EncryptionConfig is what a caller supplies to encrypt a new archive.
type EncryptionConfig struct {
	// Passphrase is consumed once, to derive the keys. The caller keeps
	// ownership and should zero it afterwards.
	Passphrase []byte
	Params     crypt.KDFParams
	// EncryptIndex hides the metadata as well. Authentication of the index
	// does not depend on it (doc/design.eml 6.4).
	EncryptIndex bool
}

// apply runs the key schedule for a new archive and fills in the writer's
// options.
//
// The archive id is generated here rather than in the writer, because the key
// schedule is bound to it: deriving first and choosing the id afterwards would
// mean keys that do not match the archive they protect.
func (e *EncryptionConfig) apply(opts *Options) error {
	if len(e.Passphrase) == 0 {
		return errors.New("an empty passphrase cannot protect anything")
	}

	params := e.Params
	if params == (crypt.KDFParams{}) {
		params = crypt.DefaultKDFParams
	}
	if err := CheckKDF(params); err != nil {
		return err
	}

	var uuid [16]byte
	if _, err := rand.Read(uuid[:]); err != nil {
		return fmt.Errorf("generating an archive id: %w", err)
	}
	keys, salt, wrapped, err := newWrappedKeys(e.Passphrase, params, uuid)
	if err != nil {
		return err
	}

	opts.Keys = keys
	opts.Salt = salt
	opts.WrappedKey = wrapped
	opts.KDFParams = params
	opts.EncryptIndex = e.EncryptIndex
	opts.ArchiveUUID = uuid
	return nil
}

// newWrappedKeys makes a random data key, derives the keys of the archive
// uuid from it, and wraps it for the passphrase. The passphrase makes none of
// the keys, so it can change later (doc/design.eml 6.2, 9.7).
func newWrappedKeys(passphrase []byte, params crypt.KDFParams, uuid [16]byte) (keys *crypt.Keys, salt, wrapped []byte, err error) {
	dataKey, err := crypt.NewDataKey()
	if err != nil {
		return nil, nil, nil, err
	}
	keys, err = crypt.NewKeys(dataKey, uuid)
	clear(dataKey)
	if err != nil {
		return nil, nil, nil, err
	}
	if salt, wrapped, err = keys.Wrap(passphrase, params); err != nil {
		keys.Zero()
		return nil, nil, nil, err
	}
	return keys, salt, wrapped, nil
}

// KDFError is a key derivation setting that the caller chose and that cannot
// be used: it is out of range, or this machine cannot afford it. It is a
// mistake in the request, so the program reports it as a usage error, and it
// is found before any passphrase is asked.
type KDFError struct{ Err error }

func (e *KDFError) Error() string { return e.Err.Error() }
func (e *KDFError) Unwrap() error { return e.Err }

// CheckKDF reports whether the settings can make a new key: they are valid,
// they are within the limits of the format, and this machine can afford their
// memory. The error is a *KDFError.
func CheckKDF(p crypt.KDFParams) error {
	if err := p.Validate(); err != nil {
		return &KDFError{err}
	}
	if p.Time > format.MaxKDFTime || p.Memory > format.MaxKDFMemoryKiB {
		return &KDFError{fmt.Errorf("kdf: time %d and memory %d KiB: the format allows at most %d and %d KiB",
			p.Time, p.Memory, format.MaxKDFTime, format.MaxKDFMemoryKiB)}
	}
	// The new parameters must open on this machine, or the key locks the
	// archive against the one that made it (doc/design.eml A.3).
	if err := checkAffordable(p); err != nil {
		return &KDFError{err}
	}
	return nil
}

// checkAffordable refuses key derivation that this machine cannot survive.
//
// Argon2id allocates its memory parameter outright, so asking for more than
// the machine has is not slow - it is an out-of-memory kill with no
// explanation. Saying so first is the difference between a diagnostic and a
// dead process (doc/design.eml A.3).
func checkAffordable(p crypt.KDFParams) error {
	return checkAffordableOn(p, kdfMemory())
}

// kdfMemory gives the RAM that checkAffordable compares with. A test sets
// it, to refuse parameters on a machine that could afford them.
var kdfMemory = totalMemory

// checkAffordableOn is checkAffordable for a given amount of RAM, so the
// decision can be tested without owning a small machine.
func checkAffordableOn(p crypt.KDFParams, ram int64) error {
	if ram <= 0 {
		return nil
	}
	if need := p.MemoryBytes(); need > ram/2 {
		return fmt.Errorf("deriving the key needs %d MiB, more than half this machine's %d MiB; "+
			"lower --kdf-memory, or run this where the archive was made",
			need/(1<<20), ram/(1<<20))
	}
	return nil
}

// encoderSlots is how many Encode calls may run at once: one for each worker,
// but no more than the memory holds (doc/design.eml 8.2). One state of zstd at
// its best speed holds 44 MB, and one at long=27 held 300 MB before the
// window was capped at the chunk. With 32 workers, that was more than the
// machines of CI had. Workers above the number wait for a free state. The
// encoder makes a state only when a call needs one, so the number is a bound,
// not what a small create holds.
func encoderSlots(opts Options, workers int, limit int64) int {
	return encoderSlotsOn(opts, workers, limit, totalMemory())
}

// encoderMemory is what one encoder state holds for the options: the estimate
// of the codec, with the tables of a dictionary when the parameters ask for
// one. It is 0 when the codec does not know, and when the spec is bad (the
// encoder reports that when it is built).
func encoderMemory(opts Options) int64 {
	name := opts.Codec
	if name == "" {
		name = "none"
	}
	chunk := opts.ChunkSize
	if chunk <= 0 {
		chunk = DefaultChunkSize
	}
	train, err := codec.TrainSize(name, opts.Params)
	if err != nil {
		return 0
	}
	per, err := codec.EncodeMemory(name, opts.Params, chunk, train != 0)
	if err != nil {
		return 0
	}
	return per
}

// encoderSlotsOn is encoderSlots for a given amount of RAM, so that the rule
// can be tested without a small machine. The states may use half of
// --memory-limit when it is given, and a sixteenth of the RAM when not.
func encoderSlotsOn(opts Options, workers int, limit, ram int64) int {
	per := encoderMemory(opts)
	if per <= 0 {
		return max(1, workers) // a bad spec is reported when the encoder is built
	}
	budget := ram / 16
	switch {
	case limit > 0:
		budget = limit / 2
	case ram <= 0:
		budget = 256 << 20
	}
	return min(max(1, workers), max(1, int(budget/per)))
}

// budgetFor sizes the in-flight memory allowance. states is the memory of
// the encoder states, which --memory-limit counts too.
//
// The design asks for the smaller of a quarter of RAM and a few chunks per
// worker (doc/design.eml 8.1). The second term is what actually binds on a large
// machine, and the first is what keeps a small one usable. With a limit, the
// data has what is left of it after the states, but two chunks at least.
func budgetFor(limit int64, workers, chunkSize int, states int64) int64 {
	return budgetForOn(limit, workers, chunkSize, totalMemory(), states)
}

// budgetForOn is budgetFor for a given amount of RAM, so that the rule can
// be tested without a small machine. ram is 0 when it is not known.
func budgetForOn(limit int64, workers, chunkSize int, ram, states int64) int64 {
	if limit > 0 {
		return max(limit-states, 2*int64(chunkSize))
	}
	byWorkers := int64(workers) * 4 * int64(chunkSize)
	if ram > 0 {
		if quarter := ram / 4; quarter < byWorkers {
			return quarter
		}
	}
	return byWorkers
}

// ListConfig drives listing.
type ListConfig struct {
	Archive      string
	Patterns     []string
	Exclude      []string       // --exclude and -X
	Regex        fsutil.Regexps // -R
	ExcludeRegex fsutil.Regexps // --exclude-regex
	Passphrase   PassphraseFunc
	// RequireEncryption refuses an archive that is not encrypted; see
	// ErrNotEncrypted.
	RequireEncryption bool
}

// Listing is the result of a listing: the matching members, and what is
// needed to describe them - the codec catalog, and every live member by id so
// that a hardlink can name its target even when a pattern filtered it out.
type Listing struct {
	Members []format.Member
	Codecs  []format.CodecSpec
	byID    map[uint64]*format.Member

	// Generation and Tombstoned describe the whole archive, whatever the
	// patterns selected.
	Generation uint64
	Tombstoned int
}

// Codec returns the catalog entry a member was stored with, and "none" for a
// member stored without a codec. A nil Listing - the verbose output of an
// extraction, which has no catalog to hand - reports false.
func (l *Listing) Codec(m *format.Member) (format.CodecSpec, bool) {
	if l == nil {
		return format.CodecSpec{}, false
	}
	if m.Codec < 0 || m.Codec >= len(l.Codecs) {
		return format.CodecSpec{Name: "none"}, true
	}
	return l.Codecs[m.Codec], true
}

// SameAs returns the path of the member whose content m shares
// (doc/design.eml 4.3), or its id when there is no listing to look it up in.
// deleted reports that the owner is a tombstone, which holds the content for
// its sharers until they go.
func (l *Listing) SameAs(m *format.Member) (path string, deleted bool) {
	if l == nil {
		return fmt.Sprintf("member %d", m.Data), false
	}
	o := l.byID[m.Data]
	if o == nil {
		return fmt.Sprintf("member %d", m.Data), false
	}
	return o.Path, o.Dead
}

// NotStored returns the bytes that m did not store because it shares the
// content of another member: the length of that member's blob.
func (l *Listing) NotStored(m *format.Member) uint64 {
	if l == nil || m.Data == 0 {
		return 0
	}
	if o := l.byID[m.Data]; o != nil {
		return o.Length
	}
	return 0
}

// HardlinkTarget returns the path a hardlink member points at, or its id
// when there is no listing to look it up in.
func (l *Listing) HardlinkTarget(m *format.Member) string {
	if l == nil {
		return fmt.Sprintf("member %d", m.HardlinkTo)
	}
	if t := l.byID[m.HardlinkTo]; t != nil {
		return t.Path
	}
	return fmt.Sprintf("member %d", m.HardlinkTo)
}

// ListArchive reads the index and returns the members matching the patterns,
// or all of them. Listing reads the index alone.
func ListArchive(cfg ListConfig) (*Listing, error) {
	r, err := OpenWith(cfg.Archive, OpenOptions{
		Passphrase: cfg.Passphrase, RequireEncryption: cfg.RequireEncryption,
	})
	if err != nil {
		return nil, err
	}
	defer r.Close()

	l := &Listing{
		Codecs:     r.index.Codecs,
		byID:       map[uint64]*format.Member{},
		Generation: r.tr.Generation,
	}
	all := r.AllMembers()
	for i := range all { // tombstones too: a hardlink can point to one
		m := &all[i]
		l.byID[m.ID] = m
		if m.Dead {
			l.Tombstoned++
		}
	}

	members, err := selectMembers(r.Members(), cfg.Patterns, cfg.Regex)
	if err != nil {
		return nil, err
	}
	members = excludeMembers(members, cfg.Exclude, cfg.ExcludeRegex)
	sort.Slice(members, func(i, j int) bool { return members[i].Path < members[j].Path })
	l.Members = members
	return l, nil
}

// List returns the members matching the patterns, or all of them.
func List(cfg ListConfig) ([]format.Member, error) {
	l, err := ListArchive(cfg)
	if err != nil {
		return nil, err
	}
	return l.Members, nil
}

// excludeMembers drops the members that match an exclude pattern, and
// everything under a directory that matches one. It filters in place, as
// selectMembers does.
func excludeMembers(members []format.Member, exclude []string, excludeRegex fsutil.Regexps) []format.Member {
	if len(exclude) == 0 && len(excludeRegex) == 0 {
		return members
	}
	ex := fsutil.CleanPatterns(exclude)
	out := members[:0] // in place: the caller's slice is its own copy
	for _, m := range members {
		if !ex.MatchAnyOrParent(m.Path) && !excludeRegex.MatchAnyOrParent(m.Path) {
			out = append(out, m)
		}
	}
	return out
}

// selectMembers keeps the members that match any pattern, and then, with -R,
// those that match any expression. No patterns means every member.
//
// It filters in place, so members must be the caller's own copy, as
// Reader.Members gives. At the limit of the index, a new slice for each
// filter was a copy of a GB.
//
// Each pattern and each expression must match at least one member, or the
// result is ErrNoMatch:
// a mistyped name must be reported, not answered with an empty listing or an
// extraction that quietly leaves the file out. tar does the same. It lives
// here rather than in fsutil so that the path helpers stay free of the format
// types.
func selectMembers(members []format.Member, patterns []string, regex fsutil.Regexps) ([]format.Member, error) {
	members, err := selectByPattern(members, patterns)
	if err != nil || len(regex) == 0 {
		return members, err
	}
	matched := make([]bool, len(regex))
	out := members[:0] // in place, as excludeMembers
	for _, m := range members {
		hit := false
		for i, re := range regex {
			if re.Match(m.Path) {
				matched[i], hit = true, true
			}
		}
		if hit {
			out = append(out, m)
		}
	}
	for i, ok := range matched {
		if !ok {
			return nil, fmt.Errorf("-R %q %w", regex[i].Expr, ErrNoMatch)
		}
	}
	return out, nil
}

func selectByPattern(members []format.Member, patterns []string) ([]format.Member, error) {
	if len(patterns) == 0 {
		return members, nil
	}
	cleaned := fsutil.CleanPatterns(patterns)
	matched := make([]bool, len(patterns))
	out := members[:0] // in place, as excludeMembers
	for _, m := range members {
		hit := false
		for i, p := range cleaned {
			if p.Match(m.Path) {
				matched[i], hit = true, true
			}
		}
		if hit {
			out = append(out, m)
		}
	}
	for i, ok := range matched {
		if !ok {
			return nil, fmt.Errorf("%q %w", patterns[i], ErrNoMatch)
		}
	}
	return out, nil
}

func describeMode(mode os.FileMode) string {
	switch {
	case mode&os.ModeSymlink != 0:
		return "a symbolic link"
	case mode&os.ModeDevice != 0:
		return "a device node"
	case mode&os.ModeNamedPipe != 0:
		return "a named pipe"
	case mode&os.ModeSocket != 0:
		return "a socket"
	default:
		return "an unsupported file type"
	}
}
