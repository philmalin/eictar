package codec

import (
	"bytes"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
)

// TestZstdWindowFitsTheChunk: a window larger than a chunk holds nothing, so
// the encoder caps it at the chunk, rounded up to a power of 2. At long=27
// that saves 260 MB for each state (doc/design.eml 8.2). The test measures
// the memory of one state, which is what the cap is for.
func TestZstdWindowFitsTheChunk(t *testing.T) {
	src := make([]byte, 100<<10)
	allocated := func(o EncoderOptions) uint64 {
		runtime.GC()
		var a, b runtime.MemStats
		runtime.ReadMemStats(&a)
		enc, err := NewEncoderWith("zstd", Params{"level": "12", "long": "27"}, o)
		if err != nil {
			t.Fatal(err)
		}
		enc.Encode(nil, src)
		runtime.ReadMemStats(&b)
		enc.Close()
		return b.TotalAlloc - a.TotalAlloc
	}
	capped := allocated(EncoderOptions{Concurrency: 1, MaxChunk: 4 << 20})
	full := allocated(EncoderOptions{Concurrency: 1})
	if capped > 100<<20 || full < 200<<20 {
		t.Errorf("one state at long=27: %d MB with 4 MiB chunks, %d MB with no chunk size; want under 100 and over 200",
			capped>>20, full>>20)
	}

	// The result does not change: the chunk is inside the window either way.
	chunk := make([]byte, 1<<20)
	for i := range chunk {
		chunk[i] = byte(i * 7 % 251)
	}
	dec, _ := NewDecoder("zstd", 1<<20)
	defer dec.Close()
	for _, o := range []EncoderOptions{{MaxChunk: 1 << 20}, {}} {
		enc, _ := NewEncoderWith("zstd", Params{"long": "27"}, o)
		out, _ := enc.Encode(nil, chunk)
		enc.Close()
		if got, err := dec.Decode(nil, out, len(chunk)); err != nil || len(got) != len(chunk) {
			t.Errorf("%+v: %v", o, err)
		}
	}
}

func TestEncodeMemory(t *testing.T) {
	const chunk = 4 << 20
	for _, tc := range []struct {
		name string
		p    Params
		want int64
	}{
		{"zstd", nil, 44 << 20},                  // level 12: 36 MB and two 4 MiB windows
		{"zstd", Params{"level": "3"}, 12 << 20}, // 4 MB and two windows
		{"zstd", Params{"long": "27"}, 44 << 20}, // the window capped at the chunk
		{"xz", nil, 7*chunk + 2<<20},             // 30 MB
		{"none", nil, 0},
	} {
		got, err := EncodeMemory(tc.name, tc.p, chunk, false)
		if err != nil || got != tc.want {
			t.Errorf("%s %v: %d, %v; want %d", tc.name, tc.p, got, err, tc.want)
		}
	}
	if got, _ := EncodeMemory("zstd", Params{"long": "27"}, 128<<20, false); got != 36<<20+2<<27 {
		t.Errorf("long=27 with 128 MiB chunks: %d", got)
	}
}

// slow is an encoder that counts the calls in progress.
type slow struct{ now, most atomic.Int32 }

func (s *slow) Encode(dst, src []byte) ([]byte, error) {
	n := s.now.Add(1)
	for m := s.most.Load(); n > m && !s.most.CompareAndSwap(m, n); m = s.most.Load() {
	}
	time.Sleep(5 * time.Millisecond)
	s.now.Add(-1)
	return append(dst, src...), nil
}
func (s *slow) Resolved() map[string]any { return nil }
func (s *slow) Close() error             { return nil }

// TestLimitedBoundsTheCalls: with 2 slots, 8 callers never have more than 2
// calls in progress.
func TestLimitedBoundsTheCalls(t *testing.T) {
	s := &slow{}
	enc := &limited{Encoder: s, slots: make(chan struct{}, 2)}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); enc.Encode(nil, []byte("x")) }()
	}
	wg.Wait()
	if m := s.most.Load(); m != 2 {
		t.Errorf("at most %d calls at once, want 2", m)
	}
}

// TestDecodeMemory: what a new decoder allocates for its first chunk, beyond
// the destination, is at most DecodeMemory. That is all it allocates, live
// or garbage, so it bounds what stays live. xz makes many small values that
// are garbage at once, so its count is the dictionary alone: one chunk
// (doc/Security_Audit_Pass_2.eml, finding 24).
func TestDecodeMemory(t *testing.T) {
	files := sourceLike(300)
	dict, err := TrainDict("zstd", nil, files, 64<<10, 40000)
	if err != nil {
		t.Fatal(err)
	}
	for _, chunk := range []int{64 << 10, 4 << 20, 32 << 20} {
		src := make([]byte, chunk)
		for i := range src {
			src[i] = byte(i * i % 7)
		}
		for _, tc := range []struct {
			name string
			dict []byte
		}{{"zstd", nil}, {"zstd", dict}, {"flate", nil}, {"gzip", nil}, {"s2", nil}, {"none", nil}} {
			enc, err := NewEncoderWith(tc.name, nil, EncoderOptions{Concurrency: 1, MaxChunk: chunk, Dict: tc.dict})
			if err != nil {
				t.Fatal(err)
			}
			packed, err := enc.Encode(nil, src)
			enc.Close()
			if err != nil {
				t.Fatal(err)
			}
			dst := make([]byte, 0, chunk)
			runtime.GC()
			var a, b runtime.MemStats
			runtime.ReadMemStats(&a)
			dec, err := NewDecoderWithDict(tc.name, chunk, tc.dict)
			if err != nil {
				t.Fatal(err)
			}
			_, err = dec.Decode(dst, packed, chunk)
			runtime.ReadMemStats(&b)
			dec.Close()
			if err != nil {
				t.Fatal(err)
			}
			if got, want := int64(b.TotalAlloc-a.TotalAlloc), DecodeMemory(tc.name, chunk); got > want {
				t.Errorf("%s (dictionary %v), chunks of %d: %d bytes, more than DecodeMemory %d",
					tc.name, tc.dict != nil, chunk, got, want)
			}
		}
		if got := DecodeMemory("xz", chunk); got < int64(chunk) {
			t.Errorf("xz, chunks of %d: %d, less than its dictionary", chunk, got)
		}
	}
	// For a small chunk, the state of the xz decoder and its garbage are
	// most of what it allocates, and they are inside the estimate too.
	src := bytes.Repeat([]byte("xz state "), 400)
	enc, err := NewEncoder("xz", nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	packed, err := enc.Encode(nil, src)
	if err != nil {
		t.Fatal(err)
	}
	dst := make([]byte, 0, len(src))
	runtime.GC()
	var a, b runtime.MemStats
	runtime.ReadMemStats(&a)
	dec, _ := NewDecoder("xz", len(src))
	_, err = dec.Decode(dst, packed, len(src))
	runtime.ReadMemStats(&b)
	if got, want := int64(b.TotalAlloc-a.TotalAlloc), DecodeMemory("xz", len(src)); err != nil || got > want {
		t.Errorf("xz, a chunk of %d bytes: %d bytes, %v; want at most DecodeMemory %d", len(src), got, err, want)
	}
	if got := DecodeMemory("nope", 1<<30); got != defaultDecodeMemory {
		t.Errorf("an unknown codec: %d, want the default", got)
	}
}

// TestZstdMakesStatesOnDemand: the library makes every state at the first
// call, so a create of one small file held 24 of them (1 GB). The encoder
// makes a state when a call finds none free: one for calls in turn, and no
// more than the concurrency for calls at the same time.
func TestZstdMakesStatesOnDemand(t *testing.T) {
	src := bytes.Repeat([]byte("states on demand. "), 5000)
	enc, err := NewEncoderWith("zstd", nil, EncoderOptions{Concurrency: 8, MaxChunk: len(src)})
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close()
	start := EncodersMade()
	for range 5 {
		if _, err := enc.Encode(nil, src); err != nil {
			t.Fatal(err)
		}
	}
	if got := EncodersMade() - start; got > 0 {
		t.Errorf("5 calls in turn made %d more states, want 0 (the first is made with the encoder)", got)
	}

	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				enc.Encode(nil, src)
			}
		}()
	}
	wg.Wait()
	if got := EncodersMade() - start; got > 7 {
		t.Errorf("32 callers on a concurrency of 8 made %d more states, want at most 7", got)
	}

	if _, err := enc.Encode(nil, src); err != nil {
		t.Fatal(err)
	}
	enc.Close()
	if _, err := enc.Encode(nil, src); err == nil {
		t.Error("a call after Close was accepted")
	}
}

// TestZstdPoolGivesTheLibraryFrames: the pool of encoders gives the same
// bytes as one library encoder that holds all the states, which is what the
// codec built before. With and without a dictionary, for each speed.
func TestZstdPoolGivesTheLibraryFrames(t *testing.T) {
	const chunk = 256 << 10
	var chunks [][]byte
	for i := range 6 {
		var b bytes.Buffer
		for j := 0; b.Len() < chunk; j++ {
			fmt.Fprintf(&b, "line %d of chunk %d: the quick brown fox %d\n", j, i, j*j%97)
		}
		chunks = append(chunks, b.Bytes()[:chunk])
	}
	var samples [][]byte
	for _, c := range chunks {
		for o := 0; o+2000 <= len(c); o += 7000 {
			samples = append(samples, c[o:o+2000])
		}
	}
	for _, level := range []int{1, 3, 7, 12, 19} {
		p := Params{"level": fmt.Sprint(level)}
		window, err := zstdWindow(0, level, chunk)
		if err != nil {
			t.Fatal(err)
		}
		dict, err := TrainDict("zstd", p, samples, 16<<10, 99)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range [][]byte{nil, dict} {
			opts := []zstd.EOption{
				zstd.WithEncoderLevel(zstd.EncoderLevelFromZstd(level)),
				zstd.WithEncoderConcurrency(4),
				zstd.WithWindowSize(window),
			}
			if d != nil {
				opts = append(opts, zstd.WithEncoderDict(d))
			}
			ref, err := zstd.NewWriter(nil, opts...)
			if err != nil {
				t.Fatal(err)
			}
			enc, err := NewEncoderWith("zstd", p, EncoderOptions{Concurrency: 4, Dict: d, MaxChunk: chunk})
			if err != nil {
				t.Fatal(err)
			}
			got := make([][]byte, len(chunks))
			var wg sync.WaitGroup
			for i := range chunks {
				wg.Add(1)
				go func() {
					defer wg.Done()
					got[i], _ = enc.Encode(nil, chunks[i])
				}()
			}
			wg.Wait()
			for i, c := range chunks {
				if want := ref.EncodeAll(c, nil); !bytes.Equal(got[i], want) {
					t.Errorf("level %d, dictionary %v, chunk %d: %d bytes differ from the library's %d", level, d != nil, i, len(got[i]), len(want))
				}
			}
			enc.Close()
			ref.Close()
		}
	}
}

// TestEncodeMemoryDictionary: the library keeps tables for a dictionary beside
// those of a state, and the estimate counts them for each speed.
func TestEncodeMemoryDictionary(t *testing.T) {
	const mib = 1 << 20
	for _, tc := range []struct {
		level string
		want  int64
	}{
		{"1", 2*mib + 2*4*mib},
		{"3", 6*mib + 2*4*mib},
		{"7", 12*mib + 2*4*mib},
		{"12", 72*mib + 2*4*mib},
	} {
		got, err := EncodeMemory("zstd", Params{"level": tc.level}, 4*mib, true)
		if err != nil || got != tc.want {
			t.Errorf("level %s with a dictionary: %d, %v; want %d", tc.level, got, err, tc.want)
		}
	}
	if got, _ := EncodeMemory("xz", nil, 4*mib, true); got != 7*4*mib+2*mib {
		t.Errorf("xz with a dictionary flag: %d, want the same as without", got)
	}
}

// TestZstdSpeedsAreKnown: every level gets a speed that the tables know. A
// library with a speed that eictar does not know (ultra came after v1.20.5)
// would otherwise give a memory of 0.
func TestZstdSpeedsAreKnown(t *testing.T) {
	for level := zstdLevelMin; level <= zstdLevelMax; level++ {
		name := zstd.EncoderLevelFromZstd(level).String()
		if _, ok := zstdSpeeds[name]; !ok {
			t.Errorf("level %d: the library speed %q is not in zstdSpeeds", level, name)
		}
		if _, err := EncodeMemory("zstd", Params{"level": fmt.Sprint(level)}, 4<<20, false); err != nil {
			t.Errorf("level %d: %v", level, err)
		}
	}
}

// TestZstdUnknownSpeedIsAnError: a speed that is not in the tables is an
// error from the memory and from the encoder, before any work.
func TestZstdUnknownSpeedIsAnError(t *testing.T) {
	best := zstdSpeeds["best"]
	delete(zstdSpeeds, "best")
	defer func() { zstdSpeeds["best"] = best }()
	p := Params{"level": "12"}
	if got, err := EncodeMemory("zstd", p, 4<<20, false); err == nil {
		t.Errorf("EncodeMemory of an unknown speed: %d, no error", got)
	}
	if _, err := NewEncoderWith("zstd", p, EncoderOptions{Concurrency: 1, MaxChunk: 4 << 20}); err == nil {
		t.Error("an encoder for an unknown speed was made")
	}
	if _, err := NewEncoderWith("zstd", Params{"level": "12", "long": "20"}, EncoderOptions{Concurrency: 1}); err == nil {
		t.Error("an encoder for an unknown speed, with long, was made")
	}
}

// TestEncodeMemoryUltra: the numbers of the ultra speed, measured with a
// library that has it (see encodeMemory). With a window of 4 MiB or less, and
// with a window of 8 MiB, whose tables are larger.
func TestEncodeMemoryUltra(t *testing.T) {
	if zstd.EncoderLevelFromZstd(19).String() != "ultra" {
		t.Skip("the library has no ultra speed")
	}
	const mib = 1 << 20
	for _, tc := range []struct {
		chunk int
		dict  bool
		want  int64
	}{
		{4 * mib, false, 52*mib + 2*4*mib},
		{4 * mib, true, 63*mib + 2*4*mib},
		{8 * mib, false, 84*mib + 2*8*mib},
		{8 * mib, true, 95*mib + 2*8*mib},
	} {
		got, err := EncodeMemory("zstd", Params{"level": "19"}, tc.chunk, tc.dict)
		if err != nil || got != tc.want {
			t.Errorf("level 19, chunks of %d, dictionary %v: %d, %v; want %d", tc.chunk, tc.dict, got, err, tc.want)
		}
	}
}

// TestEncoderStates: a zstd encoder reports the states that it has made, and
// a codec that allocates for each call reports none.
func TestEncoderStates(t *testing.T) {
	src := bytes.Repeat([]byte("x"), 1000)
	enc, _ := NewEncoderWith("zstd", nil, EncoderOptions{Concurrency: 4, MaxChunk: len(src)})
	defer enc.Close()
	if got := EncoderStates(enc); got != 0 {
		t.Errorf("a new encoder has %d states, want 0: it holds none before its first call", got)
	}
	enc.Encode(nil, src)
	if got := EncoderStates(enc); got != 1 {
		t.Errorf("after one call, %d states, want 1", got)
	}
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				enc.Encode(nil, src)
			}
		}()
	}
	wg.Wait()
	if got := EncoderStates(enc); got < 1 || got > 4 {
		t.Errorf("%d states, want 1 to 4", got)
	}
	xz, _ := NewEncoderWith("xz", nil, EncoderOptions{Concurrency: 4})
	defer xz.Close()
	if got := EncoderStates(xz); got != 0 {
		t.Errorf("xz has %d states, want 0", got)
	}
}
