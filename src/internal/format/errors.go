package format

import "errors"

// Sentinel errors. Callers distinguish "this is not an eictar archive" from
// "this archive is damaged" from "this archive is too new for me", because the
// three warrant different exit codes (doc/design.eml section 10.7) and very
// different advice to the user.
var (
	// ErrBadMagic means the bytes are not an eictar structure at all.
	ErrBadMagic = errors.New("not an eictar archive: bad magic")

	// ErrUnsupportedVersion means the structure is an eictar one, but its
	// major version is beyond what this build understands.
	ErrUnsupportedVersion = errors.New("unsupported format version")

	// ErrChecksum means a fixed structure failed its CRC-32C, so the archive
	// is damaged rather than merely foreign.
	ErrChecksum = errors.New("checksum mismatch")

	// ErrTruncated means the input is shorter than the structure requires.
	ErrTruncated = errors.New("truncated")

	// ErrCorruptIndex means the index failed to decompress, decode, or passed
	// decode but violates an invariant the rest of the code relies on.
	ErrCorruptIndex = errors.New("corrupt index")

	// ErrIndexTooLarge means the index exceeded the decode limit. It is
	// reported separately from ErrCorruptIndex because it is the signature of
	// a decompression bomb rather than of ordinary damage.
	ErrIndexTooLarge = errors.New("index exceeds maximum decoded size")

	// ErrCorruptData means a member's content failed to decode: a chunk that
	// its codec refuses, or that decodes to another size than the index
	// gives. It is damage, as a digest that does not match is.
	ErrCorruptData = errors.New("corrupt member data")

	// ErrVersionMismatch means the header and the trailer disagree about the
	// format version, which no writer of ours produces.
	ErrVersionMismatch = errors.New("header and trailer version mismatch")
)

// ErrWriterRefusal marks an error that the writer gives when it refuses to
// make an archive that a reader would refuse: too many members, chunks or
// data segments, or an index that does not pass Validate. It is not damage:
// no archive was altered, and the run exits 4, not 3 (doc/design.eml 10.7).
var ErrWriterRefusal = errors.New("refused by the writer")

type writerRefusal struct{ err error }

func (r writerRefusal) Error() string { return r.err.Error() }
func (r writerRefusal) Unwrap() error { return r.err }
func (r writerRefusal) Is(target error) bool {
	return target == ErrWriterRefusal
}

// WriterRefusal marks err as one that the writer gave. The message does not
// change, and errors.Is still finds what err wraps; errors.Is also finds
// ErrWriterRefusal, which the callers use to tell it from damage that a
// reader finds. A nil err stays nil.
func WriterRefusal(err error) error {
	if err == nil {
		return nil
	}
	return writerRefusal{err}
}
