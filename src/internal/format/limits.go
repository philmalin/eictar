package format

import (
	"fmt"
	"reflect"
)

// The limits that DecodeIndex applies to a plain CBOR index, in one place, so
// that the writer applies the same ones and refuses an index that no reader
// would accept (doc/design.eml 5.3). Encode calls them before it commits to
// the bytes, so a failure leaves the archive as it was.

// maxArrayElements is the most elements that one CBOR array may hold in an
// index of inputLen bytes. The decoder takes it as its bound, and the writer
// checks its arrays against it. An array of n elements takes at least n
// bytes, so the writer may use the largest index that it can make:
// MaxIndexMembers elements are the most that any index holds.
func maxArrayElements(inputLen int) int {
	maxElems := inputLen / minBytesPerElement
	maxElems = min(maxElems, MaxIndexMembers)
	// The library requires at least 16, and a tiny valid index must still
	// decode.
	return max(maxElems, 16)
}

// checkPlainIndex applies the limits on the bytes of a plain index: the size,
// and the memory that they decode into. maxSize is MaxIndexSize, a parameter
// so that a test can give a small one.
func checkPlainIndex(b []byte, maxSize int) error {
	if len(b) > maxSize {
		return fmt.Errorf("format: %w: %d bytes", ErrIndexTooLarge, len(b))
	}
	cost, err := decodedCost(b, reflect.TypeFor[Index]())
	if err != nil {
		return err
	}
	if limit := max(MinIndexMemory, MaxIndexMemoryRatio*uint64(len(b))); cost > limit {
		return fmt.Errorf("format: %w: its %d bytes decode to about %d bytes of memory, more than %d times as many",
			ErrIndexTooLarge, len(b), cost, MaxIndexMemoryRatio)
	}
	return nil
}

// checkShape applies to the Go value what the decoder applies to the CBOR: the
// bound on each array and on each map. The decoder applies it to every array,
// so also to the chunk table and the data map of one member, not only to the
// members. The checks of the catalogs and of the extended attributes in
// Validate are tighter, and stay.
func (ix *Index) checkShape() error {
	limit := maxArrayElements(MaxIndexMembers)
	array := func(m *Member, what string, n int) error {
		if n <= limit {
			return nil
		}
		where := "the index"
		if m != nil {
			where = fmt.Sprintf("%q", m.Path)
		}
		return fmt.Errorf("format: %w: %s has %d %s, more than the limit of %d",
			ErrIndexTooLarge, where, n, what, limit)
	}
	pairs := func(m *Member, what string, n int) error {
		if n <= maxIndexMapPairs {
			return nil
		}
		return fmt.Errorf("format: %w: %q has %d %s, more than the limit of %d",
			ErrIndexTooLarge, m.Path, n, what, maxIndexMapPairs)
	}

	if err := array(nil, "members", len(ix.Members)); err != nil {
		return err
	}
	if err := array(nil, "codec entries", len(ix.Codecs)); err != nil {
		return err
	}
	if err := array(nil, "dictionaries", len(ix.Dicts)); err != nil {
		return err
	}
	for i := range ix.Members {
		m := &ix.Members[i]
		if err := array(m, "chunks", len(m.Chunks)); err != nil {
			if m.Type == TypeReg {
				return fmt.Errorf("%w; use a larger chunk size", err)
			}
			return err
		}
		if err := array(m, "data segments", len(m.Sparse)); err != nil {
			return err
		}
		if err := array(m, "device numbers", len(m.RDev)); err != nil {
			return err
		}
		if err := pairs(m, "extended attributes", len(m.Xattrs)); err != nil {
			return err
		}
	}
	for i := range ix.Codecs {
		if n := len(ix.Codecs[i].Params); n > maxIndexMapPairs {
			return fmt.Errorf("format: %w: codec %d has %d parameters, more than the limit of %d",
				ErrIndexTooLarge, i, n, maxIndexMapPairs)
		}
	}
	return nil
}
