package format

import (
	"bytes"
	"errors"
	"testing"
)

// chunkedIndex gives an index of one regular file with n chunks of 512 bytes
// that compress to 20.
func chunkedIndex(n int) *Index {
	chunks := make([]uint32, n)
	for i := range chunks {
		chunks[i] = 20
	}
	return &Index{
		Version: IndexVersion, Generation: 1,
		Codecs: []CodecSpec{{Name: "zstd"}},
		Members: []Member{{
			ID: 1, Generation: 1, Path: "big.img", Type: TypeReg, Mode: 0o644,
			MTimeNanos: 1, Size: uint64(512 * n), Digest: make([]byte, DigestSize),
			Codec: 0, ChunkSize: 512, Offset: 16, Length: uint64(20 * n), Chunks: chunks,
		}},
	}
}

// mustRoundTrip checks the invariant of the writer: what Encode returns,
// DecodeIndex accepts, with the flags that Encode gives.
func mustRoundTrip(t *testing.T, ix *Index, opt EncodeOptions) *EncodedIndex {
	t.Helper()
	enc, err := ix.Encode(opt)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if _, err := DecodeIndex(enc.Bytes, enc.Flags, nil); err != nil {
		t.Fatalf("DecodeIndex of what Encode returned: %v", err)
	}
	return enc
}

// TestEncodeRefusesTooManyChunks: the chunk table is an array, and the
// decoder refuses one with more than MaxIndexMembers elements. The writer
// refuses it too, and accepts the largest that the reader accepts.
func TestEncodeRefusesTooManyChunks(t *testing.T) {
	mustRoundTrip(t, chunkedIndex(MaxIndexMembers), EncodeOptions{Compress: true})

	_, err := chunkedIndex(MaxIndexMembers + 1).Encode(EncodeOptions{Compress: true})
	if !errors.Is(err, ErrIndexTooLarge) {
		t.Fatalf("Encode = %v, want ErrIndexTooLarge", err)
	}
}

// TestEncodeRefusesTooManySegments: the same for the data map of a sparse
// file.
func TestEncodeRefusesTooManySegments(t *testing.T) {
	n := MaxIndexMembers + 1
	segs := make([]SparseSegment, n)
	for i := range segs {
		segs[i] = SparseSegment{Offset: uint64(2 * i), Length: 1}
	}
	ix := chunkedIndex(1)
	m := &ix.Members[0]
	m.Sparse = segs
	m.Size = uint64(2 * n)
	m.ChunkSize = 1 << 23
	m.Chunks = []uint32{uint32(n)}
	m.Length = uint64(n)
	if err := ix.Validate(); err != nil {
		t.Fatalf("the test index is not valid: %v", err)
	}
	if _, err := ix.Encode(EncodeOptions{Compress: true}); !errors.Is(err, ErrIndexTooLarge) {
		t.Fatalf("Encode = %v, want ErrIndexTooLarge", err)
	}
}

// TestCheckPlainIndexLimits: the size and the memory of a plain index, the
// limits that DecodeIndex and Encode share.
func TestCheckPlainIndexLimits(t *testing.T) {
	b := []byte{0xa0} // an empty map
	if err := checkPlainIndex(b, 1); err != nil {
		t.Errorf("at the size limit: %v", err)
	}
	if err := checkPlainIndex(b, 0); !errors.Is(err, ErrIndexTooLarge) {
		t.Errorf("above the size limit: %v, want ErrIndexTooLarge", err)
	}

	// A map with a members array of empty maps: each takes one byte and
	// decodes to a Member.
	const n = 100_000
	bomb := append([]byte{0xa1, 0x67}, "members"...)
	bomb = append(bomb, 0x9a, 0, 0x01, 0x86, 0xa0) // an array of 100000 items
	bomb = append(bomb, bytes.Repeat([]byte{0xa0}, n)...)
	if err := checkPlainIndex(bomb, MaxIndexSize); !errors.Is(err, ErrIndexTooLarge) {
		t.Errorf("a memory bomb: %v, want ErrIndexTooLarge", err)
	}
}

// TestEncodeStoresWhatExpandsTooMuch: an index that the reader would refuse
// for its ratio when compressed is stored as it is.
func TestEncodeStoresWhatExpandsTooMuch(t *testing.T) {
	old := minIndexLimit
	minIndexLimit = 1 << 10
	t.Cleanup(func() { minIndexLimit = old })

	// 200,000 equal chunk lengths: about 200 KB, which zstd makes a few hundred
	// bytes. 200 times that is less than 200 KB.
	enc := mustRoundTrip(t, chunkedIndex(200_000), EncodeOptions{Compress: true})
	if enc.Flags&FlagIndexCompressed != 0 {
		t.Error("the index is compressed, and the reader refuses it for its ratio")
	}

	// A small index still compresses.
	enc = mustRoundTrip(t, chunkedIndex(100), EncodeOptions{Compress: true})
	if enc.Flags&FlagIndexCompressed == 0 {
		t.Error("a small index is not compressed")
	}
}
