package archive

import (
	"cmp"
	"crypto/subtle"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/philmalin/eictar/src/internal/codec"
	"github.com/philmalin/eictar/src/internal/crypt"
	"github.com/philmalin/eictar/src/internal/format"
)

// The index checks the length of a sealed chunk with format.SealTagSize,
// and the cipher adds crypt.Overhead. If the two differ, the two array
// types differ, and the build fails.
var _ [format.SealTagSize]struct{} = [crypt.Overhead]struct{}{}

// Reader opens an archive for listing and extraction.
//
// Everything it needs to answer a question lives in the index, so listing
// touches only the tail of the file, and extracting one member reads only
// that member's bytes.
type Reader struct {
	f    archiveFile
	path string
	size int64

	hdr   format.Header
	tr    format.Trailer
	index *format.Index

	crypto *format.CryptoHeader
	keys   *crypt.Keys
	// borrowedKeys means keys belong to the caller, who zeroes them.
	borrowedKeys bool

	// dicts holds each dictionary that a member needed, by id. Extraction
	// decodes members in parallel, so dictMu guards it.
	dictMu sync.Mutex
	dicts  map[uint32][]byte

	// byID finds the owner of shared content; extraction asks from several
	// goroutines, so it is built once.
	byIDOnce sync.Once
	byID     map[uint64]*format.Member

	// decoders holds the decoders that no member is using, by what they
	// decode. Making a zstd decoder costs more than decoding a small file,
	// and with a dictionary much more, so they are used again (doc/design.eml
	// 8.3). Each WriteMember takes one and gives it back, so a list never
	// holds more decoders than there are callers at one time. A worker that
	// decodes many members uses a decoderSet of its own instead, with no
	// lock.
	decMu    sync.Mutex
	decoders map[decoderKey][]codec.Decoder

	// bufHeld is the capacity, in bytes, of the chunk buffers that the
	// decode workers and helpers hold: those of the decoder sets, and the
	// spare ones of a slotPool. It changes when a buffer is made, grows, or
	// is left to the collector, and not for each chunk. limitHeap reads it to
	// tell the live heap that is buffers from the live heap that grows with
	// the number of members.
	bufHeld atomic.Int64
	// bufPeak is the most that bufHeld has been. A test reads it to know that
	// something was held during a run.
	bufPeak  atomic.Int64
	decClose bool
}

// maxDecoderKinds bounds the kinds of decoder that the pool and a decoderSet
// keep. The codec, the chunk size and the dictionary come from the index, so a
// hostile archive can give each member a kind of its own. Each idle decoder
// holds its tables, and a dictionary when it has one. Without a bound, an
// index of a million members with a million chunk sizes keeps a million
// decoders. A real archive has one kind for each catalog entry and chunk size
// that it uses: a few. A decoder of a kind beyond the bound is closed after
// its member, as each decoder was before the pool.
const maxDecoderKinds = 16

// decoderKey is what makes two decoders the same: the codec, the chunk size
// that bounds each decode, and the dictionary.
type decoderKey struct {
	codec string
	chunk int
	dict  uint32
}

// PassphraseFunc supplies the passphrase for an encrypted archive. It is
// called only after the archive has been found to need one, so a plaintext
// archive never prompts.
type PassphraseFunc func() ([]byte, error)

// ErrNotEncrypted means an archive the caller expected to be encrypted is
// not. That is how a stripped or substituted archive shows itself: clearing
// the header flag and rewriting the plaintext index needs no passphrase, and
// yields an archive that opens without asking for one (doc/design.eml 14.4).
var ErrNotEncrypted = errors.New("the archive is not encrypted")

// ErrAlreadyEncrypted means an archive that --encrypt-archive was to encrypt
// is encrypted already (doc/design.eml 9.11).
var ErrAlreadyEncrypted = errors.New("the archive is already encrypted")

// OpenOptions configures Open.
type OpenOptions struct {
	// Passphrase supplies the key for an encrypted archive. Nil means an
	// encrypted archive is reported as such rather than opened.
	Passphrase PassphraseFunc
	// RequireEncryption refuses an archive that is not encrypted.
	RequireEncryption bool
	// RequirePlaintext refuses an archive that is encrypted, with
	// ErrAlreadyEncrypted, before the crypto header is read and before any
	// passphrase is asked (--encrypt-archive, doc/design.eml 9.11).
	RequirePlaintext bool

	// checkKDF, when set, is called with the crypto header after the check of
	// the machine and before the passphrase is asked. A change of passphrase
	// checks its new parameters with it.
	checkKDF func(*format.CryptoHeader) error

	// keys, when set, are used instead of a passphrase. They stay the
	// caller's: the reader does not zero them. Repair uses this to derive the
	// keys once for many candidate trailers.
	keys *crypt.Keys

	// keepKeys, when set, receives the derived keys if load unlocked the
	// archive before failing; the caller then owns and zeroes them. Repair
	// uses this to avoid running Argon2id a second time when the newest
	// trailer is intact but its index is damaged.
	keepKeys **crypt.Keys

	// indexBudget, when set, is how many bytes of index the reader can still
	// read and hash. A load that needs more stops with errIndexBudget and
	// reads nothing. Repair shares one budget among all its candidates
	// (doc/Security_Audit_Pass_2.eml, finding 23).
	indexBudget *int64
}

// Open reads an archive's header, trailer and index.
//
// ask may be nil, in which case an encrypted archive is reported as such
// rather than opened.
func Open(path string, ask PassphraseFunc) (*Reader, error) {
	return OpenWith(path, OpenOptions{Passphrase: ask})
}

// OpenWith is Open with options.
func OpenWith(path string, opt OpenOptions) (*Reader, error) {
	f, err := fsys.OpenArchive(path, os.O_RDONLY)
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", path, err)
	}

	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}

	r := &Reader{f: f, path: path, size: fi.Size()}
	if err := r.load(opt); err != nil {
		// An append writes in place, so until its trailer lands the file
		// ends in its blobs, and a reader finds damage. If a writer holds
		// the lock, that is a write in progress (doc/design.eml 9.6). The
		// probe takes the lock if no one holds it, and the close below
		// releases it. Only a reader that holds no lock can probe: a
		// writer's own load would find its own lock.
		if IsDamage(err) && errors.Is(lockFile(f), ErrLocked) {
			err = fmt.Errorf("%s: %w", path, ErrLocked)
		}
		if opt.keepKeys != nil && r.keys != nil {
			*opt.keepKeys = r.keys
			r.keys = nil
		}
		r.Close()
		return nil, err
	}
	return r, nil
}

// repairHint ends the message for a damaged trailer. That is what a crash
// during a mutation leaves, and the reader does not fall back to an older
// generation by itself (doc/design.eml 9.5).
const repairHint = "; if a write to the archive was interrupted, --repair restores the last complete generation"

// Encrypted reports whether the archive's members are sealed.
func (r *Reader) Encrypted() bool { return r.hdr.Encrypted() }

func (r *Reader) load(opt OpenOptions) error {
	if r.size < format.HeaderSize+format.TrailerSize {
		return fmt.Errorf("%s: %w: %d bytes is too small to be an archive",
			r.path, format.ErrTruncated, r.size)
	}

	hdrBytes := make([]byte, format.HeaderSize)
	if _, err := r.f.ReadAt(hdrBytes, 0); err != nil {
		return fmt.Errorf("%s: reading header: %w", r.path, err)
	}
	if err := r.hdr.UnmarshalBinary(hdrBytes); err != nil {
		return fmt.Errorf("%s: %w", r.path, err)
	}

	trBytes := make([]byte, format.TrailerSize)
	if _, err := r.f.ReadAt(trBytes, r.size-format.TrailerSize); err != nil {
		return fmt.Errorf("%s: reading trailer: %w", r.path, err)
	}
	if err := r.tr.UnmarshalBinary(trBytes); err != nil {
		return fmt.Errorf("%s: %w%s", r.path, err, repairHint)
	}
	if err := r.tr.ValidateAgainst(&r.hdr, r.size); err != nil {
		return fmt.Errorf("%s: %w%s", r.path, err, repairHint)
	}

	if r.hdr.Encrypted() && opt.RequirePlaintext {
		return fmt.Errorf("%s: %w; to change its passphrase, use --change-passphrase", r.path, ErrAlreadyEncrypted)
	}
	if r.hdr.Encrypted() && opt.keys != nil {
		r.keys, r.borrowedKeys = opt.keys, true
	} else if r.hdr.Encrypted() {
		if err := r.unlock(opt.Passphrase, opt.checkKDF); err != nil {
			return err
		}
	} else if opt.RequireEncryption {
		// Checked before anything else is read, so a stripped archive cannot
		// even show a listing to someone who expected a sealed one.
		return fmt.Errorf("%s: %w; if it should be, it has been replaced or stripped",
			r.path, ErrNotEncrypted)
	}

	// The trailer's length is already known to fit inside the file, but a
	// large sparse file can still claim an index of gigabytes. Refuse before
	// allocating rather than after.
	if r.tr.IndexLength > format.MaxIndexSize {
		return fmt.Errorf("%s: %w: trailer claims a %d-byte index",
			r.path, format.ErrIndexTooLarge, r.tr.IndexLength)
	}

	if b := opt.indexBudget; b != nil {
		if r.tr.IndexLength > uint64(*b) {
			return errIndexBudget
		}
		*b -= int64(r.tr.IndexLength)
	}

	indexBytes := make([]byte, r.tr.IndexLength)
	if _, err := r.f.ReadAt(indexBytes, int64(r.tr.IndexOffset)); err != nil {
		return fmt.Errorf("%s: reading index: %w", r.path, err)
	}

	// The digest is checked before the index is decoded: damage should be
	// reported as damage, not as a confusing decode failure. With a key the
	// digest is keyed, so this also refuses metadata an attacker edited
	// without being able to read it (doc/design.eml 6.4).
	var authKey []byte
	if r.keys != nil {
		authKey = r.keys.IndexAuthKey()
	}
	want := crypt.IndexDigest(authKey, r.hdr.ArchiveUUID, r.tr.Generation, indexBytes)
	if subtle.ConstantTimeCompare(want[:], r.tr.IndexDigest[:]) != 1 {
		if r.keys != nil {
			return fmt.Errorf("%s: %w: the index failed authentication; its metadata has been altered",
				r.path, format.ErrChecksum)
		}
		return fmt.Errorf("%s: %w: index digest does not match the trailer%s",
			r.path, format.ErrChecksum, repairHint)
	}

	var open format.Opener
	if r.tr.IndexEncrypted() {
		if r.keys == nil {
			return fmt.Errorf("%s: the index is encrypted but no passphrase was supplied", r.path)
		}
		gen := r.tr.Generation
		key := r.keys.IndexKey(gen)
		open = func(ciphertext []byte) ([]byte, error) {
			return crypt.OpenIndex(key, gen, ciphertext)
		}
	}

	index, err := format.DecodeIndex(indexBytes, r.tr.Flags, open)
	if err != nil {
		return fmt.Errorf("%s: %w", r.path, err)
	}
	r.index = index

	if got, want := index.LiveCount(), r.tr.LiveMembers; got != want {
		return fmt.Errorf("%s: %w: trailer counts %d live members, the index holds %d",
			r.path, format.ErrCorruptIndex, want, got)
	}
	return r.validateMemberRanges()
}

// validateMemberRanges checks every blob against the archive it claims to live
// in.
//
// format.Index.Validate cannot do this: it has no file in front of it, so it
// can only check a member against itself. Here the body and the index bounds
// are known, and a member that points outside them - into the header, into the
// index, or past the end of the file - is a corrupt index rather than a read
// that happens to fail later, or worse, one that happens to succeed and return
// the wrong bytes.
func (r *Reader) validateMemberRanges() error {
	body := uint64(r.hdr.BodyOffset())
	indexStart := r.tr.IndexOffset // the trailer check puts it at body or after
	// inBody reports whether [off,+length) lies inside [body, indexStart).
	// No sum or difference can wrap: off is at most indexStart before the
	// subtraction.
	inBody := func(off, length uint64) bool {
		return off >= body && off <= indexStart && length <= indexStart-off
	}

	for _, d := range r.index.Dicts {
		if !inBody(d.Offset, d.Length) {
			return fmt.Errorf("%s: %w: dictionary %d blob [%d,+%d) lies outside the archive body [%d,%d)",
				r.path, format.ErrCorruptIndex, d.ID, d.Offset, d.Length, body, indexStart)
		}
		if (d.Enc != nil) != r.hdr.Encrypted() {
			if d.Enc != nil {
				return fmt.Errorf("%s: %w: dictionary %d is sealed in a plaintext archive",
					r.path, format.ErrCorruptIndex, d.ID)
			}
			return fmt.Errorf("%s: %w: dictionary %d is unsealed in an encrypted archive",
				r.path, format.ErrCorruptIndex, d.ID)
		}
		// A dictionary is one message: its plaintext, and the tag when it
		// is sealed.
		want := uint64(d.Size)
		if d.Enc != nil {
			want += crypt.Overhead
		}
		if d.Length != want {
			return fmt.Errorf("%s: %w: dictionary %d is %d bytes on disk, want %d",
				r.path, format.ErrCorruptIndex, d.ID, d.Length, want)
		}
	}

	for i := range r.index.Members {
		m := &r.index.Members[i]
		if !m.Type.HasPayload() || m.Length == 0 {
			continue
		}
		if (m.Enc != nil) != r.hdr.Encrypted() {
			if m.Enc != nil {
				return fmt.Errorf("%s: %w: member %q is sealed in a plaintext archive",
					r.path, format.ErrCorruptIndex, m.Path)
			}
			return fmt.Errorf("%s: %w: member %q is unsealed in an encrypted archive",
				r.path, format.ErrCorruptIndex, m.Path)
		}
		if !inBody(m.Offset, m.Length) {
			return fmt.Errorf("%s: %w: member %q blob [%d,+%d) lies outside the archive body [%d,%d)",
				r.path, format.ErrCorruptIndex, m.Path, m.Offset, m.Length, body, indexStart)
		}
	}
	return r.validateNoOverlap()
}

// validateNoOverlap refuses two blobs, of members or of dictionaries, that
// share a byte. No writer makes one: a member with the content of another
// names it with data, and has no blob. Before, compact and --encrypt-archive
// copied the bytes once for each member that named them, so that a small
// archive made a large one, and --info gave a dead space below 0
// (doc/Security_Audit_Pass_2.eml, finding 21).
func (r *Reader) validateNoOverlap() error {
	type blob struct {
		off, length uint64
		dict        bool // index is in Dicts, not in Members
		index       int
	}
	var blobs []blob
	// Validate gives each dictionary a length, and a length only to a reg
	// member. A member with no blob can still have an offset, which eictar
	// 1.1.0 and earlier wrote (format.md 8.3): it is no blob.
	for i, d := range r.index.Dicts {
		blobs = append(blobs, blob{d.Offset, d.Length, true, i})
	}
	for i := range r.index.Members {
		if m := &r.index.Members[i]; m.Length > 0 {
			blobs = append(blobs, blob{m.Offset, m.Length, false, i})
		}
	}
	what := func(b blob) string {
		if b.dict {
			return fmt.Sprintf("dictionary %d", r.index.Dicts[b.index].ID)
		}
		return fmt.Sprintf("member %q", r.index.Members[b.index].Path)
	}
	slices.SortFunc(blobs, func(a, b blob) int { return cmp.Compare(a.off, b.off) })
	// Each blob is inside the body, so no end can wrap.
	for i := 1; i < len(blobs); i++ {
		if prev, b := blobs[i-1], blobs[i]; b.off < prev.off+prev.length {
			return fmt.Errorf("%s: %w: the blob of %s [%d,+%d) overlaps the blob of %s [%d,+%d)",
				r.path, format.ErrCorruptIndex, what(b), b.off, b.length, what(prev), prev.off, prev.length)
		}
	}
	return nil
}

// unlock reads the crypto header and derives the archive's keys.
func (r *Reader) unlock(ask PassphraseFunc, check func(*format.CryptoHeader) error) error {
	if ask == nil {
		return fmt.Errorf("%s: this archive is encrypted and no passphrase was supplied", r.path)
	}

	cryptoBytes := make([]byte, r.hdr.CryptoHeaderLen)
	if _, err := r.f.ReadAt(cryptoBytes, format.HeaderSize); err != nil {
		return fmt.Errorf("%s: reading crypto header: %w", r.path, err)
	}

	ch, err := format.UnmarshalCryptoHeader(cryptoBytes)
	if err != nil {
		return fmt.Errorf("%s: %w", r.path, err)
	}
	r.crypto = ch

	params := crypt.KDFParams{Time: ch.Time, Memory: ch.Memory, Threads: ch.Threads}

	// The parameters are the archive's, not ours. Check this machine can
	// afford them before asking for a passphrase: after is too late to be
	// useful, and deriving without checking is an out-of-memory kill with
	// no explanation (doc/design.eml A.3).
	if err := checkAffordable(params); err != nil {
		return fmt.Errorf("%s: %w", r.path, err)
	}

	if check != nil {
		if err := check(ch); err != nil {
			return err
		}
	}

	passphrase, err := ask()
	if err != nil {
		return err
	}
	defer zero(passphrase)

	// A wrong passphrase gives another key-encryption key, and the wrapped
	// data key fails its tag: that is the check (doc/design.eml 6.2).
	keys, err := crypt.Unlock(passphrase, ch.Salt, r.hdr.ArchiveUUID, params, ch.Key)
	if err != nil {
		return fmt.Errorf("%s: %w", r.path, err)
	}
	r.keys = keys
	return nil
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// Header returns the archive header.
func (r *Reader) Header() format.Header { return r.hdr }

// Trailer returns the archive trailer.
func (r *Reader) Trailer() format.Trailer { return r.tr }

// Members returns the live members, in index order.
func (r *Reader) Members() []format.Member { return r.index.Live() }

// AllMembers returns every member, tombstones included. A live hardlink can
// point to a tombstone, whose blob still holds the content (doc/design.eml
// 9.2), so resolving one needs the whole list.
func (r *Reader) AllMembers() []format.Member { return r.index.Members }

// CodecName returns the codec a member was compressed with, or "none".
func (r *Reader) CodecName(m *format.Member) (string, error) {
	if m.Codec == format.NoCodec {
		return "none", nil
	}
	if m.Codec < 0 || m.Codec >= len(r.index.Codecs) {
		return "", fmt.Errorf("%w: member %q references codec %d of %d",
			format.ErrCorruptIndex, m.Path, m.Codec, len(r.index.Codecs))
	}
	return r.index.Codecs[m.Codec].Name, nil
}

// WriteMember decodes a member's content to dst, verifying its digest.
//
// The digest check covers the whole member, so a truncated or altered blob is
// caught even when every individual chunk decodes cleanly.
func (r *Reader) WriteMember(m *format.Member, dst io.Writer) error {
	return r.writeMember(m, dst, nil, nil)
}

// writeMember is WriteMember with the decoders of one goroutine. With a nil
// set, it takes a decoder from the shared pool of the Reader. A non-nil onRaw
// gets each chunk as it is on disk, before it is unsealed or decoded.
func (r *Reader) writeMember(m *format.Member, dst io.Writer, set *decoderSet, onRaw func([]byte)) error {
	if !m.Type.HasPayload() {
		return nil
	}
	// A member that shares another's content reads the owner's blob, with
	// the owner's codec and keys: the chunk AAD binds the owner's id
	// (doc/design.eml 4.3). The index checks that the owner has the same
	// payload and digest, and holds a blob of its own.
	if m.Data != 0 {
		o := r.Owner(m)
		if o == nil {
			return fmt.Errorf("%w: member %q shares the content of member %d, which does not exist",
				format.ErrCorruptIndex, m.Path, m.Data)
		}
		m = o
	}

	codecName, err := r.CodecName(m)
	if err != nil {
		return err
	}

	// The chunk table describes the payload: the whole file when it is dense,
	// only its data segments when it has holes (doc/design.eml 5.2).
	payload := m.PayloadSize()

	chunkSize := int(m.ChunkSize)
	if chunkSize <= 0 {
		if payload != 0 {
			return fmt.Errorf("%w: member %q has content but no chunk size",
				format.ErrCorruptIndex, m.Path)
		}
		chunkSize = DefaultChunkSize
	}

	key := decoderKey{codec: codecName, chunk: chunkSize}
	if m.Codec >= 0 && m.Codec < len(r.index.Codecs) {
		key.dict = r.index.Codecs[m.Codec].Dict
	}
	var dec codec.Decoder
	if set != nil {
		dec, err = set.take(key, m)
	} else {
		dec, err = r.takeDecoder(key, m)
	}
	if err != nil {
		return err
	}
	// A decoder that returned an error is closed, not used again: nothing
	// says what state the error left it in.
	mc := &memberCopy{r: r, m: m, chunkSize: chunkSize, payload: payload, key: key, dec: dec, set: set, onRaw: onRaw}
	defer func() {
		switch {
		case set != nil && !set.holds(key, dec):
			dec.Close()
		case mc.decodeFailed && set != nil:
			set.drop(key)
		case mc.decodeFailed:
			dec.Close()
		case set == nil:
			r.giveDecoder(key, dec)
		}
	}()

	var sealer *crypt.MemberSealer
	if m.Enc != nil {
		if r.keys == nil {
			return fmt.Errorf("%s: member %q is encrypted and no passphrase was supplied",
				r.path, m.Path)
		}
		memberKey, err := r.keys.MemberKey(m.Enc.Salt)
		if err != nil {
			return fmt.Errorf("%s: member %q: %w", r.path, m.Path, err)
		}
		if sealer, err = crypt.NewMemberSealer(memberKey, m.ID); err != nil {
			return fmt.Errorf("%s: member %q: %w", r.path, m.Path, err)
		}
	} else if r.keys != nil && r.hdr.Encrypted() && len(m.Chunks) > 0 {
		// An encrypted archive whose member claims to be in the clear: the
		// index says one thing and the header another. A member with no chunks
		// has no blob, and so no enc (doc/format.md 8.3).
		return fmt.Errorf("%s: %w: member %q is unsealed in an encrypted archive",
			r.path, format.ErrCorruptIndex, m.Path)
	}

	var hasher hash.Hash
	if set != nil {
		set.hasher.Reset()
		hasher = set.hasher
	} else {
		hasher = newDigest(r.keys)
	}
	mc.sealer = sealer
	mc.out = io.MultiWriter(dst, hasher)

	var remaining uint64
	if set != nil && set.pool != nil && onRaw == nil && len(m.Chunks) > 1 {
		remaining, err = mc.parallel()
	} else {
		remaining, err = mc.serial()
	}
	if err != nil {
		return err
	}
	if remaining != 0 {
		return fmt.Errorf("%w: member %q carries %d bytes but its chunks cover %d",
			format.ErrCorruptIndex, m.Path, payload, payload-remaining)
	}
	if len(m.Digest) == format.DigestSize {
		if got := hasher.Sum(nil); subtle.ConstantTimeCompare(got, m.Digest) != 1 {
			return fmt.Errorf("%w: member %q failed its digest check",
				format.ErrChecksum, m.Path)
		}
	}
	return nil
}

// memberCopy is the work of writeMember on the chunks of one member: read,
// unseal and decode each one, and write the content to out in order.
type memberCopy struct {
	r         *Reader
	m         *format.Member
	chunkSize int
	payload   uint64
	key       decoderKey
	dec       codec.Decoder
	sealer    *crypt.MemberSealer // nil when the member is not sealed
	out       io.Writer
	set       *decoderSet // nil, or the buffers of the caller
	onRaw     func([]byte)
	// decodeFailed is set when dec returned an error: it is not used again.
	decodeFailed bool
}

// chunkJob is where a chunk is, and how much content it holds.
type chunkJob struct {
	off       int64
	onDisk    uint64
	plainSize uint64
}

// decodeChunk reads chunk i at c, unseals it and decodes it. The content is
// in raw or in plain, whichever the chunk was stored in, so it is valid until
// the buffers are used again. It returns the buffers, which can have grown.
// failed is true when dec returned an error.
func (mc *memberCopy) decodeChunk(i int, c chunkJob, dec codec.Decoder, raw, plain []byte) (content, newRaw, newPlain []byte, failed bool, err error) {
	before := cap(raw) + cap(plain)
	content, newRaw, newPlain, failed, err = mc.decodeChunkInto(i, c, dec, raw, plain)
	if grown := cap(newRaw) + cap(newPlain) - before; grown != 0 {
		mc.r.notePeak(mc.r.bufHeld.Add(int64(grown)))
	}
	return content, newRaw, newPlain, failed, err
}

// notePeak raises bufPeak to n if n is more.
func (r *Reader) notePeak(n int64) {
	for {
		old := r.bufPeak.Load()
		if n <= old || r.bufPeak.CompareAndSwap(old, n) {
			return
		}
	}
}

// decodeChunkInto is decodeChunk without the count of the held buffers.
func (mc *memberCopy) decodeChunkInto(i int, c chunkJob, dec codec.Decoder, raw, plain []byte) (content, newRaw, newPlain []byte, failed bool, err error) {
	r, m := mc.r, mc.m
	if cap(raw) < int(c.onDisk) {
		raw = make([]byte, c.onDisk)
	}
	raw = raw[:c.onDisk]
	if _, err := r.f.ReadAt(raw, c.off); err != nil {
		return nil, raw, plain, false, fmt.Errorf("%s: reading chunk %d of %q: %w", r.path, i, m.Path, err)
	}
	if mc.onRaw != nil {
		mc.onRaw(raw)
	}

	// Unseal first: everything below works on the compressed form, and
	// the tag covers exactly what was written. The chunk is opened in
	// place, so a worker holds two buffers, not three
	// (doc/Security_Audit_Pass_2.eml, finding 24). raw is read again for
	// the next chunk.
	encoded := raw
	if mc.sealer != nil {
		final := i == len(m.Chunks)-1
		encoded, err = mc.sealer.Open(raw[:0], raw, uint64(i), final)
		if err != nil {
			return nil, raw, plain, false, fmt.Errorf("%s: member %q: %w", r.path, m.Path, err)
		}
	}

	// A chunk that compression would have grown is stored as plaintext.
	// Compressed chunks are always strictly shorter than their plaintext,
	// so equality here is unambiguous (doc/design.eml 4.1). Under
	// encryption the comparison is against the encoded form, which is why
	// it is made after unsealing rather than against the on-disk length.
	if uint64(len(encoded)) == c.plainSize {
		return encoded, raw, plain, false, nil
	}
	plain, err = dec.Decode(plain[:0], encoded, int(c.plainSize))
	if err != nil {
		// The codec's own error says what it found; the sentinel says
		// that this is damage, not I/O (exit 3, doc/design.eml 10.7).
		return nil, raw, plain, true, fmt.Errorf("%w: chunk %d of %q: %v", format.ErrCorruptData, i, m.Path, err)
	}
	return plain, raw, plain, false, nil
}

// plan returns the chunks that the table describes, and how much of the
// payload they leave. A chunk with no content to cover ends the plan, with
// the error that the chunk gets when it is reached.
func (mc *memberCopy) plan() (jobs []chunkJob, remaining uint64, err error) {
	m := mc.m
	off, remaining := int64(m.Offset), mc.payload
	jobs = make([]chunkJob, 0, len(m.Chunks))
	for _, onDisk := range m.Chunks {
		plainSize := min(uint64(mc.chunkSize), remaining)
		if plainSize == 0 {
			return jobs, remaining, fmt.Errorf("%w: member %q has %d chunks but only %d bytes of content",
				format.ErrCorruptIndex, m.Path, len(m.Chunks), mc.payload)
		}
		jobs = append(jobs, chunkJob{off, uint64(onDisk), plainSize})
		off += int64(onDisk)
		remaining -= plainSize
	}
	return jobs, remaining, nil
}

// serial writes the chunks one after the other, on this goroutine.
func (mc *memberCopy) serial() (remaining uint64, err error) {
	var raw, plain []byte
	// A worker uses its two buffers again for each member. A new pair for
	// each member left the old pair to the collector, and the heap held
	// twice what the workers need (doc/Security_Audit_Pass_2.eml,
	// finding 24).
	if mc.set != nil {
		raw, plain = mc.set.raw, mc.set.plain
		defer func() { mc.set.raw, mc.set.plain = raw, plain }()
	} else {
		// No set keeps them: they go to the collector at the end.
		defer func() { mc.r.bufHeld.Add(-int64(cap(raw) + cap(plain))) }()
	}
	jobs, remaining, planErr := mc.plan()
	for i, c := range jobs {
		var content []byte
		var failed bool
		content, raw, plain, failed, err = mc.decodeChunk(i, c, mc.dec, raw, plain)
		if failed {
			mc.decodeFailed = true
		}
		if err != nil {
			return 0, err
		}
		if _, err := mc.out.Write(content); err != nil {
			return 0, fmt.Errorf("writing %q: %w", mc.m.Path, err)
		}
	}
	if planErr != nil {
		return 0, planErr
	}
	return remaining, nil
}

// Owner returns the member whose blob holds m's content: m itself, or the
// member that m shares its content with (doc/design.eml 4.3). It returns nil
// for an owner that the index does not hold.
func (r *Reader) Owner(m *format.Member) *format.Member {
	if m.Data == 0 {
		return m
	}
	r.byIDOnce.Do(func() {
		r.byID = make(map[uint64]*format.Member, len(r.index.Members))
		for i := range r.index.Members {
			r.byID[r.index.Members[i].ID] = &r.index.Members[i]
		}
	})
	return r.byID[m.Data]
}

// Close releases the archive file and wipes the key material the reader held.
func (r *Reader) Close() error {
	r.decMu.Lock()
	for _, list := range r.decoders {
		for _, dec := range list {
			dec.Close()
		}
	}
	r.decoders = nil
	r.decClose = true
	r.decMu.Unlock()

	if r.keys != nil && !r.borrowedKeys {
		r.keys.Zero()
	}
	r.keys = nil
	if r.f == nil {
		return nil
	}
	err := r.f.Close()
	r.f = nil
	return err
}

// takeDecoder returns a decoder for m's chunks: a free one when there is one,
// or a new one. The caller gives it back with giveDecoder.
func (r *Reader) takeDecoder(key decoderKey, m *format.Member) (codec.Decoder, error) {
	r.decMu.Lock()
	if list := r.decoders[key]; len(list) > 0 {
		dec := list[len(list)-1]
		r.decoders[key] = list[:len(list)-1]
		r.decMu.Unlock()
		return dec, nil
	}
	r.decMu.Unlock()
	return r.newDecoder(key, m)
}

// newDecoder makes a decoder for key. m names the dictionary.
func (r *Reader) newDecoder(key decoderKey, m *format.Member) (codec.Decoder, error) {
	dict, err := r.dictFor(m)
	if err != nil {
		return nil, err
	}
	return codec.NewDecoderWithDict(key.codec, key.chunk, dict)
}

// giveDecoder returns a decoder that takeDecoder gave, for the next member.
func (r *Reader) giveDecoder(key decoderKey, dec codec.Decoder) {
	r.decMu.Lock()
	defer r.decMu.Unlock()
	if r.decClose {
		dec.Close()
		return
	}
	if r.decoders == nil {
		r.decoders = map[decoderKey][]codec.Decoder{}
	}
	if _, known := r.decoders[key]; !known && len(r.decoders) >= maxDecoderKinds {
		dec.Close()
		return
	}
	r.decoders[key] = append(r.decoders[key], dec)
}

// decoderSet holds the decoders of one goroutine, one for each key, with no
// lock. A worker that decodes many members keeps one, so that the workers do
// not wait for each other on the shared pool of the Reader.
type decoderSet struct {
	r   *Reader
	dec map[decoderKey]codec.Decoder
	// raw and plain are the buffers of writeMember: the chunk as read, and
	// the chunk as decoded.
	raw, plain []byte
	// hasher is the content digest of writeMember, reset for each member.
	hasher hash.Hash
	// pool, when set, lets writeMember decode the chunks of a member with
	// helpers on the free slots of the run (slotPool). The goroutine of the
	// set holds one slot.
	pool *slotPool
}

func (r *Reader) newDecoderSet() *decoderSet {
	return &decoderSet{r: r, dec: map[decoderKey]codec.Decoder{}, hasher: newDigest(r.keys)}
}

// take returns the decoder for key, and makes it the first time. The set
// keeps the new decoder while it holds fewer than maxDecoderKinds kinds;
// otherwise the caller closes it after use (holds says which).
func (s *decoderSet) take(key decoderKey, m *format.Member) (codec.Decoder, error) {
	if dec, ok := s.dec[key]; ok {
		return dec, nil
	}
	dec, err := s.r.newDecoder(key, m)
	if err != nil {
		return nil, err
	}
	if len(s.dec) < maxDecoderKinds {
		s.dec[key] = dec
	}
	return dec, nil
}

// holds reports whether dec is the decoder that the set keeps for key.
func (s *decoderSet) holds(key decoderKey, dec codec.Decoder) bool {
	kept, ok := s.dec[key]
	return ok && kept == dec
}

// drop closes the decoder for key, after an error.
func (s *decoderSet) drop(key decoderKey) {
	if dec, ok := s.dec[key]; ok {
		dec.Close()
		delete(s.dec, key)
	}
}

// close closes every decoder of the set. A set with a pool gives its buffers
// to the pool in release; one without leaves them to the collector.
func (s *decoderSet) close() {
	for key := range s.dec {
		s.drop(key)
	}
	if s.pool == nil {
		s.dropBuffers()
	}
}

// dropBuffers leaves the buffers of the set to the collector.
func (s *decoderSet) dropBuffers() {
	s.r.bufHeld.Add(-int64(cap(s.raw) + cap(s.plain)))
	s.raw, s.plain = nil, nil
}
