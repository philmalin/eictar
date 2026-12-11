package archive

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/philmalin/eictar/src/internal/codec"
	"github.com/philmalin/eictar/src/internal/format"
	"github.com/philmalin/eictar/src/internal/testutil"
)

const parallelChunk = 1000

// parallelText is text that compresses, in about 50 chunks of parallelChunk.
func parallelText(seed int64) []byte {
	rnd := rand.New(rand.NewSource(seed))
	words := []string{"alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel"}
	var b bytes.Buffer
	for b.Len() < 50*parallelChunk {
		fmt.Fprintf(&b, "%s %d\n", words[rnd.Intn(len(words))], rnd.Intn(1000))
	}
	return b.Bytes()
}

// parallelArchive makes an archive of members of many chunks: a plain file, a
// sparse file, and a copy of the plain file, which shares its content.
func parallelArchive(t *testing.T, encrypted bool) (string, *testutil.Tree) {
	t.Helper()
	tree := testutil.NewTree(t)
	text := parallelText(1)
	tree.File("a.txt", 0o644, text)
	tree.File("b.txt", 0o644, text)
	tree.Sparse("s", 0o644, 200<<10,
		testutil.Segment{Offset: 0, Data: parallelText(2)[:20000]},
		testutil.Segment{Offset: 70000, Data: parallelText(3)[:25000]})
	cfg := CreateConfig{
		Archive: filepath.Join(t.TempDir(), "p.ect"),
		Paths:   []string{"a.txt", "b.txt", "s"},
		BaseDir: tree.Root,
		Options: Options{Codec: "zstd", ChunkSize: parallelChunk},
	}
	if encrypted {
		cfg.Encryption = &EncryptionConfig{Passphrase: []byte("correct horse"), Params: testKDF}
	}
	if _, err := CreateArchive(cfg); err != nil {
		t.Fatal(err)
	}
	return cfg.Archive, tree
}

// payloadMember returns the member with the path, or the member that holds its
// content.
func payloadMember(t *testing.T, r *Reader, path string) *format.Member {
	t.Helper()
	for i := range r.index.Members {
		if m := &r.index.Members[i]; m.Path == path && m.Type.HasPayload() {
			return r.Owner(m)
		}
	}
	t.Fatalf("no member %q", path)
	return nil
}

// withPool decodes m with a set that has a pool of total slots, of which
// free are free, to dst. The pool is returned, to see what it did.
func withPool(r *Reader, m *format.Member, dst *bytes.Buffer, total, free int) (*slotPool, error) {
	set := r.newDecoderSet()
	defer set.close()
	set.pool = newSlotPool(total, free)
	return set.pool, r.writeMember(m, dst, set, nil)
}

// goroutinesAfter waits for goroutines that ended to leave the count, and returns it.
func goroutinesAfter(want int) int {
	n := runtime.NumGoroutine()
	for i := 0; i < 100 && n > want; i++ {
		time.Sleep(5 * time.Millisecond)
		n = runtime.NumGoroutine()
	}
	return n
}

// TestParallelMemberSameAsSerial: the output and the digest check of a member
// of many chunks are the same with helpers as without, for a plain, a sealed,
// a sparse and a shared-content member.
func TestParallelMemberSameAsSerial(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		t.Run(fmt.Sprintf("encrypted=%v", encrypted), func(t *testing.T) {
			archive, tree := parallelArchive(t, encrypted)
			r := openDict(t, archive, encrypted)
			shared := false
			for _, path := range []string{"a.txt", "b.txt", "s"} {
				m := payloadMember(t, r, path)
				for i := range r.index.Members {
					shared = shared || r.index.Members[i].Data != 0
				}
				if len(m.Chunks) < 10 {
					t.Fatalf("%s has %d chunks, want many", path, len(m.Chunks))
				}
				var want bytes.Buffer
				if err := r.WriteMember(m, &want); err != nil {
					t.Fatal(err)
				}
				if path != "s" && !bytes.Equal(want.Bytes(), readAll(t, tree.Path(path))) {
					t.Fatalf("%s: the serial decode differs from the file", path)
				}
				for _, free := range []int{0, 1, 3, 7} {
					var got bytes.Buffer
					pool, err := withPool(r, m, &got, free+1, free)
					if err != nil || !bytes.Equal(got.Bytes(), want.Bytes()) {
						t.Errorf("%s with %d free slots: %v, %d bytes, want %d", path, free, err, got.Len(), want.Len())
					}
					// The helpers took the slots that were free, at once.
					if pool.peak != free+1 || pool.free != free {
						t.Errorf("%s with %d free slots: peak %d, free at the end %d, want %d and %d",
							path, free, pool.peak, pool.free, free+1, free)
					}
				}
			}
			if !shared {
				t.Error("no member shares the content of another")
			}
		})
	}
}

// corruptChunks flips a byte in each of the chunks of the member that are
// named, in the file.
func corruptChunks(t *testing.T, archive string, m *format.Member, chunks ...int) {
	t.Helper()
	for _, k := range chunks {
		off := int64(m.Offset)
		for _, n := range m.Chunks[:k] {
			off += int64(n)
		}
		flipByteAt(t, archive, off+int64(m.Chunks[k])/2)
	}
}

// TestParallelMemberBadChunk: a bad chunk k gives the error that the serial
// decode gives, after the chunks before k are written and none after it. The
// helpers end, and every slot they took is back.
func TestParallelMemberBadChunk(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		for _, bad := range [][]int{{0}, {1}, {23}, {49}, {7, 30}, {30, 7}} {
			t.Run(fmt.Sprintf("encrypted=%v/%v", encrypted, bad), func(t *testing.T) {
				archive, _ := parallelArchive(t, encrypted)
				r := openDict(t, archive, encrypted)
				m := payloadMember(t, r, "a.txt")
				corruptChunks(t, archive, m, bad...)

				var want bytes.Buffer
				wantErr := r.WriteMember(m, &want)
				if wantErr == nil {
					t.Fatal("the serial decode accepts the corrupt chunk")
				}
				first := min(bad[0], bad[len(bad)-1])
				if encrypted && want.Len() != first*parallelChunk {
					t.Fatalf("the serial decode wrote %d bytes, want %d", want.Len(), first*parallelChunk)
				}

				before := runtime.NumGoroutine()
				for range 5 {
					var got bytes.Buffer
					pool, err := withPool(r, m, &got, 8, 7)
					if err == nil || err.Error() != wantErr.Error() ||
						errors.Is(err, format.ErrCorruptData) != errors.Is(wantErr, format.ErrCorruptData) ||
						errors.Is(err, format.ErrChecksum) != errors.Is(wantErr, format.ErrChecksum) {
						t.Fatalf("error %v, want %v", err, wantErr)
					}
					if !bytes.Equal(got.Bytes(), want.Bytes()) {
						t.Fatalf("dst holds %d bytes, want %d, the same as the serial decode", got.Len(), want.Len())
					}
					if pool.free != 7 {
						t.Fatalf("%d slots are free, want 7", pool.free)
					}
				}
				if n := goroutinesAfter(before); n > before {
					t.Errorf("%d goroutines, was %d: a helper is left", n, before)
				}
			})
		}
	}
}

// TestParallelMemberDigestMismatch: a digest that does not match is found
// with helpers, after all the content is written.
func TestParallelMemberDigestMismatch(t *testing.T) {
	archive, tree := parallelArchive(t, false)
	r := openDict(t, archive, false)
	m := *payloadMember(t, r, "a.txt")
	m.Digest = bytes.Clone(m.Digest)
	m.Digest[0] ^= 1
	var got bytes.Buffer
	_, err := withPool(r, &m, &got, 4, 3)
	if !errors.Is(err, format.ErrChecksum) {
		t.Errorf("error %v, want a digest failure", err)
	}
	if !bytes.Equal(got.Bytes(), readAll(t, tree.Path("a.txt"))) {
		t.Errorf("dst holds %d bytes, want the whole content", got.Len())
	}
}

// limitWriter takes n bytes, and then fails every write.
type limitWriter struct {
	n   int
	buf bytes.Buffer
}

var errLimit = errors.New("the destination is full")

func (w *limitWriter) Write(p []byte) (int, error) {
	if w.buf.Len()+len(p) > w.n {
		return 0, errLimit
	}
	return w.buf.Write(p)
}

// TestParallelMemberDestinationFails: a destination that fails part way gives
// its error, and the helpers end.
func TestParallelMemberDestinationFails(t *testing.T) {
	archive, _ := parallelArchive(t, false)
	r := openDict(t, archive, false)
	m := payloadMember(t, r, "a.txt")
	before := runtime.NumGoroutine()
	for _, n := range []int{0, 1500, 20 * parallelChunk} {
		set := r.newDecoderSet()
		set.pool = newSlotPool(8, 7)
		w := &limitWriter{n: n}
		err := r.writeMember(m, w, set, nil)
		set.close()
		if !errors.Is(err, errLimit) {
			t.Errorf("a destination that fails after %d bytes: %v", n, err)
		}
		if set.pool.free != 7 {
			t.Errorf("%d slots are free, want 7", set.pool.free)
		}
	}
	if n := goroutinesAfter(before); n > before {
		t.Errorf("%d goroutines, was %d: a helper is left", n, before)
	}
}

// TestParallelMembersShareSlots: workers that decode at once, each with a
// pool slot, never hold more slots than the pool has, and the slots come back.
func TestParallelMembersShareSlots(t *testing.T) {
	archive, tree := parallelArchive(t, true)
	r := openDict(t, archive, true)
	m := payloadMember(t, r, "a.txt")
	want := readAll(t, tree.Path("a.txt"))
	const workers, total = 4, 6
	pool := newSlotPool(total, total-workers)
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer pool.give(1)
			set := r.newDecoderSet()
			set.pool = pool
			defer set.close()
			for range 5 {
				var got bytes.Buffer
				if err := r.writeMember(m, &got, set, nil); err != nil || !bytes.Equal(got.Bytes(), want) {
					errs <- fmt.Errorf("decode: %v, %d bytes", err, got.Len())
					return
				}
			}
			errs <- nil
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	if pool.peak > total || pool.free != total {
		t.Errorf("peak %d, free %d at the end, want at most %d and %d", pool.peak, pool.free, total, total)
	}
}

// TestRunPoolHook: extract, extract to stdout and verify of one large member
// give it the slots that no worker holds, and not more than the workers asked
// for.
func TestRunPoolHook(t *testing.T) {
	archive, tree := parallelArchive(t, false)
	var pools []*slotPool
	runPoolHook = func(p *slotPool) { pools = append(pools, p) }
	defer func() { runPoolHook = nil }()

	dest := t.TempDir()
	if _, err := Extract(ExtractConfig{Archive: archive, Destination: dest, Workers: 4, Patterns: []string{"a.txt"}}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(readAll(t, filepath.Join(dest, "a.txt")), readAll(t, tree.Path("a.txt"))) {
		t.Error("the extracted file differs")
	}
	var out bytes.Buffer
	if _, err := Extract(ExtractConfig{Archive: archive, Destination: t.TempDir(), Workers: 4, ToStdout: &out, Patterns: []string{"a.txt"}}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), readAll(t, tree.Path("a.txt"))) {
		t.Error("the content on stdout differs")
	}
	if _, err := VerifyArchive(VerifyConfig{Archive: archive, Workers: 4}); err != nil {
		t.Fatal(err)
	}
	if len(pools) != 3 {
		t.Fatalf("%d runs made a pool, want 3", len(pools))
	}
	for i, p := range pools {
		if p.total != 4 || p.peak != 4 {
			t.Errorf("run %d: %d slots, peak %d, want 4 and 4", i, p.total, p.peak)
		}
	}
}

// countingDecoder counts the chunks that it decodes.
type countingDecoder struct {
	codec.Decoder
	n *atomic.Int64
}

func (d countingDecoder) Decode(dst, src []byte, plainSize int) ([]byte, error) {
	d.n.Add(1)
	return d.Decoder.Decode(dst, src, plainSize)
}

// blockingWriter blocks its first write until release is closed.
type blockingWriter struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
	buf     bytes.Buffer
}

func (w *blockingWriter) Write(p []byte) (int, error) {
	w.once.Do(func() {
		close(w.started)
		<-w.release
	})
	return w.buf.Write(p)
}

// TestParallelMemberDecodesAheadByTheSlots: while the writer is slow, a member
// has at most as many chunks decoded and not written as it has slots.
func TestParallelMemberDecodesAheadByTheSlots(t *testing.T) {
	archive, tree := parallelArchive(t, false)
	r := openDict(t, archive, false)
	m := payloadMember(t, r, "a.txt")
	const slots = 4
	var count atomic.Int64
	key := decoderKey{codec: "zstd", chunk: parallelChunk, dict: r.index.Codecs[m.Codec].Dict}
	set := r.newDecoderSet()
	defer set.close()
	set.pool = newSlotPool(slots, slots-1)
	for range slots {
		dec, err := codec.NewDecoder("zstd", parallelChunk)
		if err != nil {
			t.Fatal(err)
		}
		r.giveDecoder(key, countingDecoder{dec, &count})
	}
	set.dec[key] = countingDecoder{Decoder: mustDecoder(t), n: &count}

	w := &blockingWriter{started: make(chan struct{}), release: make(chan struct{})}
	done := make(chan error, 1)
	go func() { done <- r.writeMember(m, w, set, nil) }()
	<-w.started
	time.Sleep(300 * time.Millisecond)
	if got := count.Load(); got > slots {
		t.Errorf("%d chunks are decoded while the first is not written, want at most %d", got, slots)
	}
	close(w.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(w.buf.Bytes(), readAll(t, tree.Path("a.txt"))) {
		t.Error("the content differs")
	}
}

func mustDecoder(t *testing.T) codec.Decoder {
	t.Helper()
	dec, err := codec.NewDecoder("zstd", parallelChunk)
	if err != nil {
		t.Fatal(err)
	}
	return dec
}

// faultDecoder fails the decode of the chunks in fail, which are named by
// their bytes on disk, and makes the failures in slow wait first. It records
// that it failed and that it was closed.
type faultDecoder struct {
	codec.Decoder
	fail map[string]error
	slow map[string]bool
	// fiveFailed is closed by the decode of chunk 5, just before it fails.
	// The decode of a slow chunk waits for it, so chunk 5 fails first.
	fiveFailed chan struct{}
	t          *testing.T
	failed     *atomic.Bool
	closed     *atomic.Int64
}

func (d *faultDecoder) Decode(dst, src []byte, plainSize int) ([]byte, error) {
	if err, ok := d.fail[string(src)]; ok {
		if d.slow[string(src)] {
			select {
			case <-d.fiveFailed:
			case <-time.After(10 * time.Second):
				d.t.Error("chunk 5 did not fail while chunk 3 was open")
			}
		} else {
			close(d.fiveFailed)
		}
		d.failed.Store(true)
		return nil, err
	}
	return d.Decoder.Decode(dst, src, plainSize)
}

func (d *faultDecoder) Close() error {
	d.closed.Add(1)
	return d.Decoder.Close()
}

// TestParallelMemberEarlierChunkFailsLater: chunks 3 and 5 are in the window
// of the helpers, and chunk 5 fails first in time. The error is the one of
// chunk 3, with chunks 0 to 2 written. A decoder that returned an error is
// closed, and is not in the pool of the reader again.
func TestParallelMemberEarlierChunkFailsLater(t *testing.T) {
	archive, _ := parallelArchive(t, false)
	r := openDict(t, archive, false)
	m := payloadMember(t, r, "a.txt")
	key := decoderKey{codec: "zstd", chunk: parallelChunk, dict: r.index.Codecs[m.Codec].Dict}
	chunk := func(k int) []byte {
		off := int64(m.Offset)
		for _, n := range m.Chunks[:k] {
			off += int64(n)
		}
		b := make([]byte, m.Chunks[k])
		if _, err := r.f.ReadAt(b, off); err != nil {
			t.Fatal(err)
		}
		return b
	}
	c3, c5 := chunk(3), chunk(5)
	if bytes.Equal(c3, c5) {
		t.Fatal("chunks 3 and 5 are the same")
	}
	err3, err5 := errors.New("bad three"), errors.New("bad five")
	fail := map[string]error{string(c3): err3, string(c5): err5}
	slow := map[string]bool{string(c3): true}

	var want bytes.Buffer
	if err := r.WriteMember(m, &want); err != nil {
		t.Fatal(err)
	}

	type wrapped struct {
		failed, closed *atomic.Bool
		n              *atomic.Int64
		dec            codec.Decoder
	}
	fiveFailed := make(chan struct{})
	var all []wrapped
	wrap := func() codec.Decoder {
		w := &faultDecoder{Decoder: mustDecoder(t), fail: fail, slow: slow, fiveFailed: fiveFailed, t: t, failed: new(atomic.Bool), closed: new(atomic.Int64)}
		all = append(all, wrapped{failed: w.failed, n: w.closed, dec: w})
		return w
	}
	set := r.newDecoderSet()
	defer set.close()
	set.pool = newSlotPool(8, 7)
	for range 7 {
		r.giveDecoder(key, wrap())
	}
	set.dec[key] = wrap()

	var got bytes.Buffer
	err := r.writeMember(m, &got, set, nil)
	if err == nil || !errors.Is(err, format.ErrCorruptData) || !strings.Contains(err.Error(), "chunk 3 of") || !strings.Contains(err.Error(), err3.Error()) {
		t.Fatalf("error %v, want the one of chunk 3", err)
	}
	if !bytes.Equal(got.Bytes(), want.Bytes()[:3*parallelChunk]) {
		t.Errorf("dst holds %d bytes, want the 3 chunks before chunk 3", got.Len())
	}
	failures := 0
	for _, w := range all {
		if !w.failed.Load() {
			continue
		}
		failures++
		if w.n.Load() != 1 {
			t.Errorf("a decoder that failed was closed %d times, want 1", w.n.Load())
		}
		for _, d := range r.decoders[key] {
			if d == w.dec {
				t.Error("a decoder that failed is in the pool again")
			}
		}
		if set.dec[key] == w.dec {
			t.Error("a decoder that failed is in the set again")
		}
	}
	if failures != 2 {
		t.Errorf("%d decoders failed, want 2: both chunks must be decoded", failures)
	}
}

// TestHeldBuffersGoBackToZero: Reader.bufHeld counts the chunk buffers that
// the workers and the helpers hold, with the spare ones of the pool. After a
// run nothing is held: extraction, extraction to stdout, --verify, a decode
// with no set, and a run that stops with an error part way through. During
// the run the count is more than 0, so the test does not pass for a counter
// that never counts.
func TestHeldBuffersGoBackToZero(t *testing.T) {
	archive, _ := parallelArchive(t, false)
	var pools []*slotPool
	var most atomic.Int64
	done := make(chan struct{})
	var watchers sync.WaitGroup
	// A watcher reads the count while the run goes on.
	runPoolHook = func(p *slotPool) {
		pools = append(pools, p)
		watchers.Add(1)
		go func() {
			defer watchers.Done()
			for {
				if n := p.held.Load(); n > most.Load() {
					most.Store(n)
				}
				select {
				case <-done:
					return
				case <-time.After(100 * time.Microsecond):
				}
			}
		}()
	}
	defer func() { runPoolHook = nil }()
	check := func(name string, err error, wantErr bool) {
		t.Helper()
		if (err != nil) != wantErr {
			t.Fatalf("%s: error %v", name, err)
		}
		if len(pools) == 0 {
			t.Fatalf("%s: no pool", name)
		}
		close(done)
		watchers.Wait()
		done = make(chan struct{})
		for _, p := range pools {
			if n := p.held.Load(); n != 0 {
				t.Errorf("%s: %d bytes held after the run, want 0", name, n)
			}
		}
		if most.Load() <= 0 {
			t.Errorf("%s: nothing was held during the run", name)
		}
		pools = nil
		most.Store(0)
	}
	_, err := Extract(ExtractConfig{Archive: archive, Destination: t.TempDir(), Workers: 4, Patterns: []string{"a.txt"}})
	check("extract", err, false)
	_, err = Extract(ExtractConfig{Archive: archive, Destination: t.TempDir(), Workers: 4, ToStdout: io.Discard, Patterns: []string{"a.txt"}})
	check("stdout", err, false)
	_, err = VerifyArchive(VerifyConfig{Archive: archive, Workers: 4})
	check("verify", err, false)

	r := openDict(t, archive, false)
	var sink bytes.Buffer
	if err := r.WriteMember(payloadMember(t, r, "a.txt"), &sink); err != nil {
		t.Fatal(err)
	}
	if n := r.bufHeld.Load(); n != 0 {
		t.Errorf("a decode with no set: %d bytes held after, want 0", n)
	}

	corruptChunks(t, archive, payloadMember(t, r, "a.txt"), 30)
	_, err = Extract(ExtractConfig{Archive: archive, Destination: t.TempDir(), Workers: 4, Patterns: []string{"a.txt"}})
	check("extract with a bad chunk", err, true)
	_, err = Extract(ExtractConfig{Archive: archive, Destination: t.TempDir(), Workers: 4, ToStdout: io.Discard, Patterns: []string{"a.txt"}})
	check("stdout with a bad chunk", err, true)
}
