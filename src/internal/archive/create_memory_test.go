package archive

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/philmalin/eictar/src/internal/codec"
	"github.com/philmalin/eictar/src/internal/format"
	"github.com/philmalin/eictar/src/internal/testutil"
)

// recordSoftLimits replaces setMemoryLimit with a function that records its
// arguments and answers 12345, as the limit that was set before.
func recordSoftLimits(t *testing.T) *[]int64 {
	t.Helper()
	t.Setenv("GOMEMLIMIT", "")
	var calls []int64
	saved := setMemoryLimit
	t.Cleanup(func() { setMemoryLimit = saved })
	setMemoryLimit = func(n int64) int64 {
		calls = append(calls, n)
		return 12345
	}
	return &calls
}

// TestCreateMakesStatesOnDemand: the library made every state of the encoder
// at the first call, so a create of one small file with 16 workers held 16
// states (0.7 GB at the best speed). The states are made when a worker needs
// one (doc/design.eml 8.2).
func TestCreateMakesStatesOnDemand(t *testing.T) {
	tree := testutil.NewTree(t)
	tree.Text("one", 0o644, "a small file")
	for i := range 40 {
		tree.Text(filepath.Join("many", string(rune('a'+i%26))+string(rune('a'+i/26))), 0o644,
			strings.Repeat("some text for the pool. ", 20000))
	}
	create := func(workers int, paths ...string) (states int64, alloc uint64) {
		runtime.GC()
		var a, b runtime.MemStats
		runtime.ReadMemStats(&a)
		before := codec.EncodersMade()
		_, err := CreateArchive(CreateConfig{
			Archive: filepath.Join(t.TempDir(), "s.ect"), Paths: paths, BaseDir: tree.Root,
			Workers: workers, Options: Options{Codec: "zstd", ChunkSize: 64 << 10},
		})
		if err != nil {
			t.Fatal(err)
		}
		runtime.ReadMemStats(&b)
		return codec.EncodersMade() - before, b.TotalAlloc - a.TotalAlloc
	}

	states, alloc := create(16, "one")
	if states != 1 {
		t.Errorf("one small file made %d states, want 1", states)
	}
	// One state at this level is about 38 MB: a create that made all 16, or
	// just 4, is over the bound.
	if alloc > 100<<20 {
		t.Errorf("one small file allocated %d MB, want under 100", alloc>>20)
	}

	if states, _ := create(4, "many"); states < 1 || states > 4 {
		t.Errorf("40 files with 4 workers made %d states, want 1 to 4", states)
	}
}

// TestBudgetCountsTheStates: --memory-limit counts the encoder states too, so
// the data has the limit less the states, and never less than two chunks.
func TestBudgetCountsTheStates(t *testing.T) {
	const chunk = 1 << 20
	for _, tc := range []struct {
		name   string
		limit  int64
		states int64
		want   int64
	}{
		{"states and data", 512 << 20, 88 << 20, 424 << 20},
		{"no states", 64 << 20, 0, 64 << 20},
		{"states fill the limit", 64 << 20, 64 << 20, 2 * chunk},
		{"states above the limit", 64 << 20, 80 << 20, 2 * chunk},
		{"no limit: the states do not change it", 0, 88 << 20, 32 << 20},
	} {
		if got := budgetForOn(tc.limit, 8, chunk, 1<<30, tc.states); got != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, got, tc.want)
		}
	}
}

// TestEncoderSlotsCountTheDictionary: a state of zstd at its best speed holds
// 80 MB with a dictionary, not 44 MB.
func TestEncoderSlotsCountTheDictionary(t *testing.T) {
	plain := Options{Codec: "zstd"}
	trained := Options{Codec: "zstd", Params: codec.Params{"train": "64K"}}
	if got := encoderSlotsOn(plain, 32, 0, 4<<30); got != 5 { // 256 MiB / 44 MiB
		t.Errorf("no dictionary: %d slots, want 5", got)
	}
	if got := encoderSlotsOn(trained, 32, 0, 4<<30); got != 3 { // 256 MiB / 80 MiB
		t.Errorf("with train: %d slots, want 3", got)
	}
	if got, want := encoderMemory(trained), int64(80<<20); got != want {
		t.Errorf("encoderMemory with train = %d, want %d", got, want)
	}
}

// checkEncodeSoftLimit runs an operation that encodes, and checks the soft
// memory limits that it sets: with a limit, one of at least the limit while
// the workers run; with none, one for the budget and the states, and in both
// the one before is set back after. GOMEMLIMIT stops it.
func checkEncodeSoftLimit(t *testing.T, calls *[]int64, name string, run func(limit int64) error) {
	t.Helper()
	const limit = 64 << 20
	for _, l := range []int64{limit, 0} {
		*calls = nil
		if err := run(l); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(*calls) != 2 || (*calls)[0] < l || (*calls)[0] <= 0 || (*calls)[1] != 12345 {
			t.Errorf("%s with limit %d: soft limits %v, want one of at least the limit, then the one before", name, l, *calls)
		}
	}

	t.Run(name+" with GOMEMLIMIT", func(t *testing.T) {
		t.Setenv("GOMEMLIMIT", "1GiB")
		*calls = nil
		if err := run(limit); err != nil || len(*calls) != 0 {
			t.Errorf("soft limits %v, %v; want none", *calls, err)
		}
	})
}

// TestEncodesSetASoftMemoryLimit: create, append and recompress set the soft
// memory limit of the Go runtime while the pipeline runs, and set it back.
// Without it, the heap grew to twice what the states and the budget hold
// before a collection (a create of 1.4 GB live reached 2.3 GB).
func TestEncodesSetASoftMemoryLimit(t *testing.T) {
	tree := mutTree(t)
	opts := Options{Codec: "zstd", ChunkSize: 4096}
	calls := recordSoftLimits(t)
	checkEncodeSoftLimit(t, calls, "create", func(limit int64) error {
		_, err := CreateArchive(CreateConfig{
			Archive: filepath.Join(t.TempDir(), "c.ect"), Paths: []string{"t"}, BaseDir: tree.Root,
			Options: opts, MemoryLimit: limit,
		})
		return err
	})
	checkEncodeSoftLimit(t, calls, "append", func(limit int64) error {
		path := mkArchive(t, tree, false, "t/a.txt")
		*calls = nil
		_, err := AppendArchive(AppendConfig{CreateConfig: CreateConfig{
			Archive: path, Paths: []string{"t/b.txt"}, BaseDir: tree.Root,
			Options: opts, MemoryLimit: limit,
		}})
		return err
	})

	// A compaction that does not encode sets none, so the encode of
	// --recompress is what adds the calls.
	path := mkArchive(t, tree, false, "t")
	*calls = nil
	if _, err := CompactArchive(CompactConfig{Archive: path}); err != nil {
		t.Fatal(err)
	}
	copied := len(*calls)
	*calls = nil
	if _, err := CompactArchive(CompactConfig{Archive: path, Recompress: &RecompressConfig{
		Codec: "zstd", ChunkSize: 4096, MemoryLimit: 64 << 20}}); err != nil {
		t.Fatal(err)
	}
	if n := len(*calls); n < copied+2 || n%2 != 0 || (*calls)[n-1] != 12345 {
		t.Errorf("recompress: soft limits %v, a plain compaction made %d; want a pair more", *calls, copied)
	}
}

// TestWriterStatesMemory: the memory of the states is the slots times one
// state, and it is what the budget and the soft limit leave out of the data.
func TestWriterStatesMemory(t *testing.T) {
	for _, tc := range []struct {
		opts Options
		want int64
	}{
		{Options{Codec: "zstd", Concurrency: 3, ChunkSize: 4 << 20}, 3 * 44 << 20},
		{Options{Codec: "zstd", Concurrency: 0, ChunkSize: 4 << 20}, 44 << 20},
		{Options{Codec: "zstd", Concurrency: 2, ChunkSize: 4 << 20, Params: codec.Params{"train": "16K"}}, 2 * 80 << 20},
		{Options{Concurrency: 4}, 0},
	} {
		w, err := Create(filepath.Join(t.TempDir(), "w.ect"), tc.opts)
		if err != nil {
			t.Fatal(err)
		}
		if got := w.statesMemory(); got != tc.want {
			t.Errorf("%+v: %d, want %d", tc.opts, got, tc.want)
		}
		w.Abort()
	}
}

// followSink keeps the buffer of TestLimitHeapFollowsTheLiveHeap alive.
var followSink []byte

// TestLimitHeapFollowsTheLiveHeap: the soft limit of a create is the memory
// in use plus the headroom, and it rises with the live heap, so that the
// headroom stays above what is live. A limit that the live heap passed made
// the collector run all the time: 300000 empty files with --memory-limit 64M
// took 57 s of CPU, not 4 s.
func TestLimitHeapFollowsTheLiveHeap(t *testing.T) {
	calls := recordSoftLimits(t)
	const headroom = 16 << 20
	update, restore := limitHeapFollowing(headroom, nil)
	if len(*calls) != 1 {
		t.Fatalf("soft limits %v after the start, want one", *calls)
	}
	start := (*calls)[0]

	// Calls before the reading do nothing, and a live heap below the limit
	// does not change it.
	for range 3 * followEvery {
		update()
	}
	if len(*calls) != 1 {
		t.Errorf("a live heap under the limit: soft limits %v, want the start only", *calls)
	}

	// The data of the run grows past the limit.
	followSink = make([]byte, 96<<20)
	for i := range followSink {
		followSink[i] = byte(i)
	}
	runtime.GC()
	for range followEvery - 1 {
		update()
	}
	if len(*calls) != 1 {
		t.Errorf("before the reading: soft limits %v, want the start only", *calls)
	}
	update()
	if len(*calls) != 2 || (*calls)[1] < 96<<20+headroom || (*calls)[1] <= start {
		t.Errorf("soft limits %v, want the start, then one of at least 96 MiB + the headroom", *calls)
	}
	followSink = nil
	restore()
	if n := len(*calls); (*calls)[n-1] != 12345 {
		t.Errorf("soft limits %v, want the one before at the end", *calls)
	}
}

// TestLimitHeapFollowingIgnoresNoHeadroomAndGOMEMLIMIT: nothing is set with no
// headroom, and when GOMEMLIMIT is set.
func TestLimitHeapFollowingIgnoresNoHeadroomAndGOMEMLIMIT(t *testing.T) {
	calls := recordSoftLimits(t)
	update, restore := limitHeapFollowing(0, nil)
	update()
	restore()
	t.Setenv("GOMEMLIMIT", "1GiB")
	update, restore = limitHeapFollowing(1<<20, nil)
	for range 2 * followEvery {
		update()
	}
	restore()
	if len(*calls) != 0 {
		t.Errorf("soft limits %v, want none", *calls)
	}
}

// TestLimitHeapFollowingDoesNotCountTheStatesTwice: the states that are made
// are in the live heap, so the headroom for them is not added to it again.
// With 24 states of 42 MB, that made the limit 1 GB above what a create
// needs, and a create of small files kept the RSS of before.
func TestLimitHeapFollowingDoesNotCountTheStatesTwice(t *testing.T) {
	const headroom = 128 << 20
	defer func() { followSink = nil }()
	for _, tc := range []struct {
		name   string
		held   func() int64
		raised bool
	}{
		{"no states made", nil, true},
		{"states made", func() int64 { return 100 << 20 }, false},
	} {
		calls := recordSoftLimits(t)
		update, restore := limitHeapFollowing(headroom, tc.held)
		followSink = make([]byte, 96<<20) // the data that grows after the start
		for i := range followSink {
			followSink[i] = byte(i)
		}
		runtime.GC()
		for range followEvery {
			update()
		}
		restore()
		// The calls: the start, a rise, the restore.
		if raised := len(*calls) == 3; raised != tc.raised {
			t.Errorf("%s: soft limits %v, raised = %v, want %v", tc.name, *calls, raised, tc.raised)
		}
	}
}

// TestEncodesFollowTheLiveHeap: a create and a recompress call update for
// each member, and the soft limit rises with the live heap that they read.
// The recompress counts the decode of a member in its headroom. The test
// reads the live heap at each member and gives it a size that the limit
// has not reached.
func TestEncodesFollowTheLiveHeap(t *testing.T) {
	const live = 1 << 40
	savedEvery, savedLive := followEvery, liveHeap
	defer func() { followEvery, liveHeap = savedEvery, savedLive }()
	followEvery = 1
	liveHeap = func() (int64, bool) { return live, true }

	calls := recordSoftLimits(t)
	tree := mutTree(t)
	const limit, chunk = 64 << 20, 4096
	opts := Options{Codec: "zstd", ChunkSize: chunk}
	path := filepath.Join(t.TempDir(), "f.ect")
	if _, err := CreateArchive(CreateConfig{Archive: path, Paths: []string{"t"}, BaseDir: tree.Root,
		Workers: 1, Options: opts, MemoryLimit: limit}); err != nil {
		t.Fatal(err)
	}
	if n := len(*calls); n != 3 || (*calls)[1] < live {
		t.Errorf("create: soft limits %v, want the start, a rise past the live heap, the restore", *calls)
	}

	// The decode of one member, from the members that --recompress keeps.
	r, err := Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	var olds []*format.Member
	for _, m := range kept(r.index.Members) {
		olds = append(olds, &m)
	}
	decode := r.workerMemory(olds, func(*format.Member) *format.Member { return nil })
	r.Close()
	if decode <= 0 {
		t.Fatalf("decode memory %d", decode)
	}

	*calls = nil
	if _, err := CompactArchive(CompactConfig{Archive: path, Recompress: &RecompressConfig{
		Codec: "zstd", ChunkSize: chunk, Workers: 1, MemoryLimit: limit}}); err != nil {
		t.Fatal(err)
	}
	states := encoderMemory(opts)
	budget := budgetFor(limit, 1, chunk, states)
	base := budget + states + decode
	want := live + base + min(base/4, 64<<20) // nothing is encoded at the first reading
	found := false
	for _, c := range *calls {
		found = found || c == want
	}
	if !found {
		t.Errorf("recompress: soft limits %v, want one of %d (the live heap, the budget, the states and the decode)", *calls, want)
	}
}
