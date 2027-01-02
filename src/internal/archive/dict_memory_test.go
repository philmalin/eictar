package archive

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/philmalin/eictar/src/internal/codec"
	"github.com/philmalin/eictar/src/internal/format"
)

// Tests of the training within --memory-limit (doc/design.eml 4.2).

// TestUseDictionaryBudgetWithLimit: with --memory-limit, the budget that the
// sampler gets is the largest that fits in the limit with the trainer for
// the dictionary size, and not below the floor. With no limit it is what it
// was.
func TestUseDictionaryBudgetWithLimit(t *testing.T) {
	const mib = 1 << 20
	for _, tc := range []struct {
		name  string
		train string
		size  int // the dictionary size that the bound uses
		limit int64
		want  int // 0: the largest that fits
	}{
		{"fixed size, no limit", "1M", mib, 0, sampleFactor * mib},
		{"auto, no limit", "auto", format.MaxDictSize, 0, sampleFactor * format.MaxDictSize},
		{"fixed size, 1 GiB", "1M", mib, 1024 * mib, 0},
		{"auto, 2 GiB", "auto", format.MaxDictSize, 2048 * mib, 0},
		{"fixed size, 64 MiB: the floor", "1M", mib, 64 * mib, trainFloor},
		{"auto, 64 MiB: the floor", "auto", format.MaxDictSize, 64 * mib, trainFloor},
		{"a limit that holds it", "1M", mib, 1 << 40, sampleFactor * mib},
		{"a small dictionary has room in 256 MiB", "16K", 16 << 10, 256 * mib, sampleFactor * 16 << 10},
		{"a budget below the floor stays", "4K", 4 << 10, 64 * mib, sampleFactor * 4 << 10},
	} {
		w := &Writer{codecName: "zstd", params: codec.Params{"train": tc.train}, memoryLimit: tc.limit}
		budget := 0
		err := w.useDictionary(func(b int) ([]sample, int, error) { budget = b; return nil, 0, nil }, func(string, ...any) {})
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if tc.want != 0 {
			if budget != tc.want {
				t.Errorf("%s: budget %d, want %d", tc.name, budget, tc.want)
			}
			continue
		}
		unbounded := sampleFactor * tc.size
		if budget >= unbounded || budget < trainFloor {
			t.Errorf("%s: budget %d, want a value from %d to below %d", tc.name, budget, trainFloor, unbounded)
			continue
		}
		if need, _ := w.trainNeed(int64(budget), budget, tc.size, 1); need > tc.limit {
			t.Errorf("%s: budget %d needs %d, over the limit %d", tc.name, budget, need, tc.limit)
		}
		if need, _ := w.trainNeed(int64(budget+1), budget+1, tc.size, 1); need <= tc.limit {
			t.Errorf("%s: budget %d is not the largest: %d needs %d, within the limit %d", tc.name, budget, budget+1, need, tc.limit)
		}
	}
}

// TestFitInputUnknownCodec: a codec with no dictionaries has no estimate, and
// that is an error.
func TestFitInputUnknownCodec(t *testing.T) {
	w := &Writer{codecName: "xz", memoryLimit: 1 << 30}
	_, err := w.fitInput(100<<20, trainFloor, func(n int) (int64, error) { return w.trainNeed(int64(n), n, 1<<20, 1) })
	if err == nil {
		t.Error("a codec with no dictionaries was accepted")
	}
}

// blockSamples are n samples of size bytes that differ from each other.
func blockSamples(n, size int) []sample {
	var out []sample
	for i := range n {
		data := []byte(fmt.Sprintf("%06d", i))
		for len(data) < size {
			data = append(data, byte(i+len(data)))
		}
		out = append(out, newSample(fmt.Sprintf("d/f%04d", i), data))
	}
	return out
}

// TestLimitCutsTheSamples: when --memory-limit leaves fewer samples than the
// dictionary asks for, and the files had more, the writer says so one time.
// It does not say so with no limit, or when the files have no more. The
// trainer gets no more than the budget.
func TestLimitCutsTheSamples(t *testing.T) {
	saved := trainDict
	t.Cleanup(func() { trainDict = saved })
	var most int
	trainDict = func(_ string, _ codec.Params, in [][]byte, _ int, _ uint32) ([]byte, error) {
		n := 0
		for _, b := range in {
			n += len(b)
		}
		most = n
		return nil, fmt.Errorf("stopped here")
	}
	samples := blockSamples(256, 4<<10) // 1 MiB
	for _, tc := range []struct {
		name      string
		limit     int64
		total     int
		wantWarns int
	}{
		{"cut", 64 << 20, 4 << 20, 1},
		{"no limit", 0, 4 << 20, 0},
		{"the files have no more", 64 << 20, 1 << 20, 0},
	} {
		w := &Writer{codecName: "zstd", params: codec.Params{"train": "16K"}, memoryLimit: tc.limit}
		rep := &recordingReporter{}
		w.useDictionary(func(int) ([]sample, int, error) { return samples, tc.total, nil }, rep.Warn)
		cuts := 0
		for _, m := range rep.warnings {
			if strings.Contains(m, "the memory limit leaves 1048576 of the 1638400 bytes of samples") {
				cuts++
			}
		}
		if cuts != tc.wantWarns {
			t.Errorf("%s: warnings %q, want %d about the limit", tc.name, rep.warnings, tc.wantWarns)
		}
		if most > trainFloor {
			t.Errorf("%s: the trainer got %d bytes", tc.name, most)
		}
	}
}

// TestTrainingSetsTheSoftLimit: with --memory-limit, the training sets the
// soft memory limit of the runtime, at least the limit, and sets it back
// after. With no limit it does nothing. When the fits succeeded, it is the
// limit, plus at most the memory that is in use apart from the samples. For
// train=auto at 2 GiB it is not the sum of two trainers on the whole budget.
func TestTrainingSetsTheSoftLimit(t *testing.T) {
	t.Setenv("GOMEMLIMIT", "")
	saved, savedTrain := setMemoryLimit, trainDict
	t.Cleanup(func() { setMemoryLimit, trainDict = saved, savedTrain })
	// The writer here has no file, so the dictionary is not kept.
	trainDict = func(string, codec.Params, [][]byte, int, uint32) ([]byte, error) {
		return nil, errors.New("stopped here")
	}
	samples, total := jsonSamples()
	inUse := memoryInUse()
	for _, tc := range []struct {
		name  string
		train string
		limit int64
	}{
		{"no limit", "16K", 0},
		{"fixed size", "16K", 256 << 20},
		{"auto, 2 GiB", "auto", 2 << 30},
		{"auto, 64 MiB: the floor", "auto", 64 << 20},
	} {
		var calls []int64
		setMemoryLimit = func(n int64) int64 { calls = append(calls, n); return 12345 }
		w := &Writer{codecName: "zstd", params: codec.Params{"train": tc.train}, memoryLimit: tc.limit, concurrency: 1}
		if err := w.useDictionary(func(int) ([]sample, int, error) { return samples, total, nil }, func(string, ...any) {}); err != nil {
			t.Fatal(err)
		}
		switch {
		case tc.limit == 0:
			if len(calls) != 0 {
				t.Errorf("%s: calls %v, want none", tc.name, calls)
			}
		case len(calls) != 2 || calls[1] != 12345:
			t.Errorf("%s: calls %v, want one, then the old value", tc.name, calls)
		case calls[0] < tc.limit:
			t.Errorf("%s: the soft limit %d is below the limit %d", tc.name, calls[0], tc.limit)
		case tc.limit >= 1<<30 && calls[0] > tc.limit+2*inUse+64<<20:
			t.Errorf("%s: the soft limit %d is above the limit %d plus the memory in use (%d)", tc.name, calls[0], tc.limit, inUse)
		}
	}
}

// shrinkEncoder is an encoder that makes the files smaller by a share of the
// size of its dictionary, so that each candidate size of train=auto gains
// more than the one before it, up to a point.
type shrinkEncoder struct{ dict []byte }

func (e shrinkEncoder) Encode(dst, src []byte) ([]byte, error) {
	return append(dst, src[:len(src)-min(len(e.dict)/16, len(src)/2)]...), nil
}
func (shrinkEncoder) Resolved() map[string]any { return nil }
func (shrinkEncoder) Close() error             { return nil }

// TestChooseDictSizeCapsTheTrials: with a limit, a candidate trains on the
// input that fits for its own size, and no more than the floor allows when
// nothing fits. With no limit, a candidate takes trialFactor times its size,
// as before.
func TestChooseDictSizeCapsTheTrials(t *testing.T) {
	savedTrain, savedEnc := trainDict, trialEncoder
	t.Cleanup(func() { trainDict, trialEncoder = savedTrain, savedEnc })
	trialEncoder = func(_ string, _ codec.Params, o codec.EncoderOptions) (codec.Encoder, error) {
		return shrinkEncoder{o.Dict}, nil
	}
	samples := blockSamples(700, 4000)
	total := 0
	for _, s := range samples {
		total += len(s.data)
	}
	for _, tc := range []struct {
		name   string
		limit  int64
		budget int
		check  func(most int) bool
		want   string
	}{
		{"floor", 64 << 20, trainFloor, func(most int) bool { return most <= trainFloor/2 && most > trainFloor/4 }, "at most half of the floor, and more than a quarter"},
		{"no limit", 0, sampleFactor * format.MaxDictSize, func(most int) bool { return most > trainFloor/2 }, "more than half of the floor"},
	} {
		most := 0
		trainDict = func(_ string, _ codec.Params, in [][]byte, size int, _ uint32) ([]byte, error) {
			n := 0
			for _, b := range in {
				n += len(b)
			}
			most = max(most, n) // the trials run in turn here: one slot
			return make([]byte, size), nil
		}
		w := &Writer{codecName: "zstd", params: codec.Params{"train": "auto"}, concurrency: 1, memoryLimit: tc.limit}
		if _, err := w.chooseDictSize(samples, total, tc.budget); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if !tc.check(most) {
			t.Errorf("%s: the largest training input is %d bytes, want %s", tc.name, most, tc.want)
		}
	}
}

// TestTrialCapUsesTheCandidateSize: with room for the small candidates and
// not for the large ones, each candidate trains on the input that fits for
// its own size, so the input falls behind 20 times the size as the size
// grows. A budget of 8 MiB held and a limit of 445 MiB leave about 640 KiB for
// two trainers of 128 KiB, and all of 20 times 4 KiB for two of 4 KiB.
func TestTrialCapUsesTheCandidateSize(t *testing.T) {
	savedTrain, savedEnc := trainDict, trialEncoder
	t.Cleanup(func() { trainDict, trialEncoder = savedTrain, savedEnc })
	trialEncoder = func(_ string, _ codec.Params, o codec.EncoderOptions) (codec.Encoder, error) {
		return shrinkEncoder{o.Dict}, nil
	}
	inputOf := map[int]int{} // candidate size -> bytes of samples
	trainDict = func(_ string, _ codec.Params, in [][]byte, size int, _ uint32) ([]byte, error) {
		n := 0
		for _, b := range in {
			n += len(b)
		}
		inputOf[size] = n
		return make([]byte, size), nil
	}
	samples := blockSamples(700, 4000)
	total := 0
	for _, s := range samples {
		total += len(s.data)
	}
	w := &Writer{codecName: "zstd", params: codec.Params{"train": "auto"}, concurrency: 1, memoryLimit: 445 << 20}
	if _, err := w.chooseDictSize(samples, total, 8<<20); err != nil {
		t.Fatal(err)
	}
	if got := inputOf[4<<10]; got < 70<<10 || got > trialFactor*(4<<10) {
		t.Errorf("a candidate of 4 KiB trained on %d bytes, want about %d", got, trialFactor*(4<<10))
	}
	if got := inputOf[128<<10]; got < trainFloor/2 || got > 700<<10 {
		t.Errorf("a candidate of 128 KiB trained on %d bytes (%v), want from %d to 700 KiB, not %d", got, inputOf, trainFloor/2, trialFactor*(128<<10))
	}
}

// TestAutoResamplesForSmallerDictUnderLimit: under --memory-limit 256M, the
// initial train=auto budget is clamped to trainFloor for a 1 MiB dictionary.
// When train=auto chooses a smaller dictionary whose full sample budget fits
// in 256 MiB, useDictionary resamples up to that budget instead of staying
// stuck at trainFloor (doc/gemini-review.eml D2).
func TestAutoResamplesForSmallerDictUnderLimit(t *testing.T) {
	savedTrain, savedEnc := trainDict, trialEncoder
	t.Cleanup(func() { trainDict, trialEncoder = savedTrain, savedEnc })
	// Only 16 KiB saves enough to win; larger candidates save no more.
	trialEncoder = func(_ string, _ codec.Params, o codec.EncoderOptions) (codec.Encoder, error) {
		capped := o.Dict
		if len(capped) > 16<<10 {
			capped = capped[:16<<10]
		}
		return shrinkEncoder{capped}, nil
	}
	var finalInput int
	trainDict = func(_ string, _ codec.Params, in [][]byte, size int, id uint32) ([]byte, error) {
		n := 0
		for _, b := range in {
			n += len(b)
		}
		if id != trialID {
			finalInput = n
			return nil, errors.New("stopped at final train")
		}
		return make([]byte, size), nil
	}

	all := blockSamples(1000, 4<<10) // 4 MiB total
	allTotal := sampleBytes(all)
	var budgets []int
	sampler := func(b int) ([]sample, int, error) {
		budgets = append(budgets, b)
		return pick(all, b), allTotal, nil
	}

	w := &Writer{codecName: "zstd", params: codec.Params{"train": "auto"}, concurrency: 1, memoryLimit: 256 << 20}
	rep := &recordingReporter{}
	if err := w.useDictionary(sampler, rep.Warn); err != nil {
		t.Fatal(err)
	}
	wantBudget := sampleFactor * (16 << 10)
	if len(budgets) != 2 || budgets[0] != trainFloor || budgets[1] != wantBudget {
		t.Fatalf("sampler budgets = %v, want [%d %d]", budgets, trainFloor, wantBudget)
	}
	if finalInput != wantBudget {
		t.Errorf("final training input = %d, want %d", finalInput, wantBudget)
	}
	for _, m := range rep.warnings {
		if strings.Contains(m, "the memory limit leaves") {
			t.Errorf("unexpected memory-limit cut warning: %q", m)
		}
	}
}
