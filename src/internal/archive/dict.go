package archive

import (
	"cmp"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/philmalin/eictar/src/internal/codec"
	"github.com/philmalin/eictar/src/internal/crypt"
	"github.com/philmalin/eictar/src/internal/format"
)

// Dictionaries (doc/design.eml 4.2): zstd trains one from samples of the
// files, the archive stores it as a blob, and each catalog entry names the
// dictionary of its codec.

const (
	// sampleSize is how much of each file the trainer sees. The start of a
	// file is what the trainer learns from; more adds little.
	sampleSize = 32 << 10
	// sampleMaxFile is the largest file that contributes to dictionary
	// training. Larger files already have ample internal history for zstd
	// and dilute the dictionary away from small files (doc/gemini-review.eml D1).
	sampleMaxFile = 128 << 10
	// sampleFactor bounds the samples: at most this many times the
	// dictionary size, which is what zstd's own trainer asks for.
	sampleFactor = 100
	// trainFloor is the smallest sample budget that --memory-limit can
	// give: less would not make a useful dictionary.
	trainFloor = 1 << 20

	// The measurement of train=auto (doc/design.eml 4.2). Each candidate
	// size trains on trialFactor times its size of samples, from the files
	// that a hash of the path does not hold out (about one in heldOut). The
	// held-out files, at most trialBudget bytes of them, are compressed with
	// and without the dictionary.
	trialFactor = 20
	heldOut     = 4
	trialBudget = 1 << 20
	// trialMargin is the share of the best net gain that a larger candidate
	// must add to win.
	trialMargin = 0.02
	// trialMinSaving is the minimum net gain, as a share of the estimated
	// compressed size without a dictionary, required to accept a dictionary
	// (doc/gemini-review.eml D4). Below this, the final training pass and
	// dictionary overhead are not worth the negligible size reduction.
	trialMinSaving = 0.01
	// trialLookahead is how many candidates may run at once from the first
	// one that is not done. Two lets each candidate run beside the next.
	trialLookahead = 2
	// trialMin is the smallest candidate, and the smallest train=SIZE.
	trialMin = 4 << 10
	// trialID is the id of the candidate dictionaries, which the archive
	// does not store. It is the lowest id outside the reserved range.
	trialID = 1 << 15
)

// errEnoughSample stops a decode once a sample is full.
var errEnoughSample = errors.New("the sample is full")

// The two choices on the samples, the held-out set and the budget, each mix
// the key of a path with their own seed, so that one does not depend on the
// other.
const (
	seedHeldOut uint64 = 0x243f6a8885a308d3
	seedBudget  uint64 = 0x13198a2e03707344
)

// sample is the start of a file, with the path that decides whether it is
// held out and whether it is picked. A choice by the position of a file in
// the tree would line up with a tree that repeats a pattern of files.
type sample struct {
	path string
	key  uint64 // pathKey(path)
	data []byte
}

func newSample(path string, data []byte) sample {
	return sample{path: path, key: pathKey(path), data: data}
}

// pathKey is the 64-bit FNV-1a hash of a path.
func pathKey(path string) uint64 {
	h := fnv.New64a()
	io.WriteString(h, path)
	return h.Sum64()
}

// mixKey is a splitmix64 step on key^seed. It is the same on all platforms.
func mixKey(key, seed uint64) uint64 {
	z := (key ^ seed) + 0x9e3779b97f4a7c15
	z = (z ^ z>>30) * 0xbf58476d1ce4e5b9
	z = (z ^ z>>27) * 0x94d049bb133111eb
	return z ^ z>>31
}

// dataOf is the content of the samples.
func dataOf(samples []sample) [][]byte {
	out := make([][]byte, len(samples))
	for i, s := range samples {
		out[i] = s.data
	}
	return out
}

// useDictionary gives the writer a dictionary, before any member is added,
// when the codec parameters ask for one (-Z zstd:train). An append reuses the
// archive's newest dictionary; otherwise sampler supplies the samples within a
// budget of bytes, and the size of all the samples there are, and a new
// dictionary is trained. With train=auto, a measurement on the samples
// chooses the size first. When no dictionary can be trained, or none pays
// for its size, the writer goes on without one, and warn says so.
func (w *Writer) useDictionary(sampler func(budget int) ([]sample, int, error), warn func(string, ...any)) error {
	size, err := codec.TrainSize(w.codecName, w.params)
	if err != nil || size == 0 {
		return err
	}
	if w.appending {
		if d, ok := newestDict(w.index.Dicts); ok {
			content, err := loadDict(w.f, w.keys, w.hdr.Encrypted(), d)
			if err != nil {
				return err
			}
			return w.switchEncoder(d.ID, content)
		}
	}
	// The budget is for the largest dictionary that the size can give.
	auto := size == codec.TrainAuto
	largest := size
	if auto {
		largest = format.MaxDictSize
	}
	budget, err := w.fitInput(sampleFactor*largest, trainFloor, func(input int) (int64, error) {
		return w.trainNeed(int64(input), input, largest, 1)
	})
	if err != nil {
		return err
	}
	samples, total, err := sampler(budget)
	if err != nil {
		return err
	}
	if auto && nothingToMeasure(samples, total) {
		if warn != nil {
			warn("compressing without a dictionary: there are too few files to measure a dictionary on")
		}
		return nil
	}
	var sizes, caps []int
	if auto {
		sizes = trialSizes(total)
		if caps, err = w.trialCaps(sizes, budget); err != nil {
			return err
		}
	}
	restore, err := w.limitTraining(samples, budget, largest, caps, sizes)
	if err != nil {
		return err
	}
	defer restore()
	inputCap := budget
	if auto {
		if size, err = w.chooseDictSizeWith(samples, total, sizes, caps); err != nil {
			return err
		}
		if size == 0 {
			if warn != nil {
				warn("compressing without a dictionary: on these files, a dictionary saves less than its own size")
			}
			return nil
		}
		if inputCap, err = w.fitInput(sampleFactor*size, trainFloor, func(input int) (int64, error) {
			return w.trainNeed(int64(input), input, size, 1)
		}); err != nil {
			return err
		}
		if inputCap > budget && total > budget {
			// The initial budget was sized for MaxDictSize under
			// --memory-limit, so it may be smaller than what the chosen
			// dictionary size can afford. Resample up to inputCap so the
			// final training sees the full sample set that fits in memory
			// (doc/gemini-review.eml D2).
			samples = nil
			if samples, total, err = sampler(inputCap); err != nil {
				return err
			}
			budget = inputCap
		}
		samples = pick(samples, inputCap)
	}
	// The limit cut the samples when it allows less than the dictionary
	// asks for, and the files had more.
	if min(inputCap, budget) < sampleFactor*size && warn != nil {
		want := min(sampleFactor*size, total)
		if got := sampleBytes(samples); got < want {
			warn("the memory limit leaves %d of the %d bytes of samples for the dictionary, so it can compress less well", got, want)
		}
	}
	content, id, err := w.train(dataOf(samples), size)
	if err != nil {
		if warn != nil {
			warn("compressing without a dictionary: %v", err)
		}
		return nil
	}
	if err := w.storeDict(id, content); err != nil {
		return err
	}
	return w.switchEncoder(id, content)
}

// trainNeed is the memory of a training under --memory-limit: held bytes of
// samples that stay in memory, and trainers trainers that each take input
// bytes of samples and make a dictionary of size bytes (codec.TrainMemory).
func (w *Writer) trainNeed(held int64, input, size int, trainers int64) (int64, error) {
	tm, err := codec.TrainMemory(w.codecName, w.params, int64(input), int64(size))
	return held + trainers*tm, err
}

// fitInput is the largest number of bytes of samples, not above upper, for
// which need is within --memory-limit (doc/design.eml 4.2), and not below
// floor. need is not decreasing. With no limit, it is upper. Below the floor
// the training can go over the limit.
//
// The result depends on the limit, the codec and the sizes only, so it is the
// same from run to run and does not depend on -j.
func (w *Writer) fitInput(upper, floor int, need func(input int) (int64, error)) (int, error) {
	if w.memoryLimit <= 0 {
		return upper, nil
	}
	fits := func(n int) (bool, error) {
		v, err := need(n)
		return v <= w.memoryLimit, err
	}
	if ok, err := fits(upper); ok || err != nil {
		return upper, err
	}
	// The largest n in [floor, upper) that fits, or floor.
	lo, hi := min(floor, upper), upper
	for lo+1 < hi {
		mid := lo + (hi-lo)/2
		ok, err := fits(mid)
		if err != nil {
			return 0, err
		}
		if ok {
			lo = mid
		} else {
			hi = mid
		}
	}
	return lo, nil
}

// trialCaps is the input of each candidate size of train=auto under
// --memory-limit: what fits for its own size, with budget bytes of samples
// held and trialLookahead trainers at once, and not below half of the floor.
// With no limit it is trialFactor times the size.
func (w *Writer) trialCaps(sizes []int, budget int) ([]int, error) {
	caps := make([]int, len(sizes))
	for i, size := range sizes {
		var err error
		caps[i], err = w.fitInput(trialFactor*size, trainFloor/2, func(input int) (int64, error) {
			return w.trainNeed(int64(budget), input, size, trialLookahead)
		})
		if err != nil {
			return nil, err
		}
	}
	return caps, nil
}

// limitTraining sets the soft memory limit of the Go runtime for the
// training, and returns the function that sets it back. Without it, the heap
// grows to twice its live size before a collection, and the garbage of the
// trainer is more than the trainer holds. The limit is what the fits
// accepted: the memory that is not the samples, plus the budget that is
// held, plus the larger of the final training (for the largest size) and the
// trials that run at once, and at least --memory-limit. It is not above
// --memory-limit plus the memory in use apart from the samples, except where
// a floor applied. With no --memory-limit, or with GOMEMLIMIT set, it does
// nothing.
func (w *Writer) limitTraining(samples []sample, budget, largest int, caps, sizes []int) (restore func(), err error) {
	if w.memoryLimit <= 0 || os.Getenv("GOMEMLIMIT") != "" {
		return func() {}, nil
	}
	peak, err := codec.TrainMemory(w.codecName, w.params, int64(budget), int64(largest))
	if err != nil {
		return nil, err
	}
	for i, c := range caps {
		tm, err := codec.TrainMemory(w.codecName, w.params, int64(c), int64(sizes[i]))
		if err != nil {
			return nil, err
		}
		peak = max(peak, trialLookahead*tm)
	}
	other := max(0, memoryInUse()-int64(sampleBytes(samples)))
	prev := setMemoryLimit(max(w.memoryLimit, other+int64(budget)+peak))
	return func() { setMemoryLimit(prev) }, nil
}

// sampleBytes is the size of the samples.
func sampleBytes(samples []sample) int {
	n := 0
	for _, s := range samples {
		n += len(s.data)
	}
	return n
}

// train makes a dictionary with an id that the archive does not have.
func (w *Writer) train(samples [][]byte, size int) ([]byte, uint32, error) {
	if len(samples) == 0 {
		return nil, 0, errors.New("there are no files to learn from")
	}
	id, err := w.newDictID()
	if err != nil {
		return nil, 0, err
	}
	content, err := trainDict(w.codecName, w.params, samples, size, id)
	if err == nil && len(content) > format.MaxDictSize {
		// The codec keeps within size, and size within the limit. This is
		// the check that the index makes on Close, made before any member
		// is compressed, so that a fault costs a notice and not the run.
		err = fmt.Errorf("the dictionary is %d bytes, above the %d limit", len(content), format.MaxDictSize)
	}
	return content, id, err
}

// dictTrial is the result of one candidate size of train=auto: the bytes
// that the dictionary saves on the whole tree, less its own size. ok is
// false when the trainer could not make the dictionary.
type dictTrial struct {
	size int
	net  float64
	ok   bool
}

// chooseDictSize measures which dictionary size makes the smallest archive
// (doc/design.eml 4.2), or returns 0 when no size saves more than it costs.
// total is the size of the samples of all the files, of which samples may be
// a part that a hash of the paths chooses. budget is the sample budget that
// the sampler had, which --memory-limit counts as held while the trainers run.
//
// The candidates are 4 KiB, 8 KiB, and so on up to the 1 MiB limit, and at
// most half of total. Each trains on the files but one in heldOut, which a
// hash of the path holds out. The held-out files are compressed with and
// without the dictionary. The saving, scaled from the held-out files to
// total, less the dictionary size, is the net gain. Files that the trainer
// saw would flatter large dictionaries.
//
// bestTrial walks the results in order of size, and the measurement stops at
// two candidates in a row with no gain. The candidates run in parallel, but
// a candidate past the stop point is not used, so the choice does not depend
// on -j.
func (w *Writer) chooseDictSize(samples []sample, total, budget int) (int, error) {
	if nothingToMeasure(samples, total) {
		return 0, nil
	}
	sizes := trialSizes(total)
	// With --memory-limit, the trainers that run at once and the samples
	// that are held must fit in it: each candidate takes the input that
	// fits for its own size, with trialLookahead trainers at once. Without
	// it, a candidate takes trialFactor times its size.
	caps, err := w.trialCaps(sizes, budget)
	if err != nil {
		return 0, err
	}
	return w.chooseDictSizeWith(samples, total, sizes, caps)
}

func (w *Writer) chooseDictSizeWith(samples []sample, total int, sizes, caps []int) (int, error) {
	if nothingToMeasure(samples, total) {
		return 0, nil
	}
	training, held := splitHeldOut(samples)
	held = pick(held, trialBudget)
	heldBytes := 0
	for _, s := range held {
		heldBytes += len(s.data)
	}

	// compressed is the size of the held-out files with dict, or without a
	// dictionary when dict is nil. Each call has its own encoder, at the
	// archive's level. A window of one sample gives the same result as a
	// window of a chunk, in less memory.
	compressed := func(dict []byte) (int, error) {
		enc, err := trialEncoder(w.codecName, w.params, codec.EncoderOptions{Concurrency: 1, Dict: dict, MaxChunk: sampleSize})
		if err != nil {
			return 0, err
		}
		defer enc.Close()
		n := 0
		var buf []byte
		for _, s := range held {
			if buf, err = enc.Encode(buf[:0], s.data); err != nil {
				return 0, err
			}
			n += len(buf)
		}
		return n, nil
	}
	base, err := compressed(nil)
	if err != nil {
		return 0, err
	}
	best, bestNet, err := runTrials(len(sizes), max(1, w.concurrency), func(i int) (dictTrial, error) {
		t := dictTrial{size: sizes[i]}
		dict, err := trainDict(w.codecName, w.params, dataOf(pick(training, caps[i])), t.size, trialID)
		if err != nil {
			return t, nil // a candidate that cannot be trained has no gain
		}
		n, err := compressed(dict)
		if err != nil {
			return t, err
		}
		t.net, t.ok = netGain(base, n, len(dict), total, heldBytes), true
		return t, nil
	})
	if err != nil || best == 0 {
		return 0, err
	}
	scaledBase := float64(base) * float64(total) / float64(heldBytes)
	if bestNet < trialMinSaving*scaledBase {
		return 0, nil
	}
	return best, nil
}

// nothingToMeasure is true when chooseDictSize has nothing to measure: no
// sample is held out, or the held-out samples have no bytes, or the files
// are too small for any candidate size. That is not the same as a measurement
// that finds no gain.
func nothingToMeasure(samples []sample, total int) bool {
	_, held := splitHeldOut(samples)
	for _, s := range pick(held, trialBudget) {
		if len(s.data) > 0 {
			return len(trialSizes(total)) == 0
		}
	}
	return true
}

// trainDict and trialEncoder are the trainer and the encoder of the
// measurement. A test replaces them, to make them fail.
var (
	trainDict    = codec.TrainDict
	trialEncoder = codec.NewEncoderWith
)

// splitHeldOut divides the samples into training and held-out sets: the
// bottom len(samples)/heldOut samples by mixKey(s.key, seedHeldOut) (ties
// broken by path) are held out, and the rest are for training. This is
// deterministic, independent of input order, and eliminates small-tree
// variance compared to an independent Bernoulli split (doc/gemini-review.eml D5).
// The order of each returned part preserves the order of samples.
func splitHeldOut(samples []sample) (training, held []sample) {
	nHeld := len(samples) / heldOut
	if nHeld == 0 {
		return slices.Clone(samples), nil
	}
	order := make([]int, len(samples))
	for i := range order {
		order[i] = i
	}
	slices.SortFunc(order, func(a, b int) int {
		if c := cmp.Compare(mixKey(samples[a].key, seedHeldOut), mixKey(samples[b].key, seedHeldOut)); c != 0 {
			return c
		}
		return cmp.Compare(samples[a].path, samples[b].path)
	})
	isHeld := make([]bool, len(samples))
	for _, idx := range order[:nHeld] {
		isHeld[idx] = true
	}
	training = make([]sample, 0, len(samples)-nHeld)
	held = make([]sample, 0, nHeld)
	for i, s := range samples {
		if isHeld[i] {
			held = append(held, s)
		} else {
			training = append(training, s)
		}
	}
	return training, held
}

// trialSizes is the candidate sizes for total bytes of samples: 4 KiB, then
// each double, up to the limit and to half of total.
func trialSizes(total int) []int {
	var sizes []int
	for size := trialMin; size <= format.MaxDictSize && 2*size <= total; size *= 2 {
		sizes = append(sizes, size)
	}
	return sizes
}

// netGain is what a dictionary of dictLen bytes saves on the whole tree:
// the held-out files of heldBytes are base bytes compressed without it and n
// with it, and they stand for total bytes.
func netGain(base, n, dictLen, total, heldBytes int) float64 {
	return float64(base-n)*float64(total)/float64(heldBytes) - float64(dictLen)
}

// runTrials measures the candidates 0 to n-1 with trial, and returns the
// size that bestTrial chooses, or the first error.
//
// The candidates start in order of size. At most slots run at once: that is
// -j, bounded by memory, as for the compression. A candidate starts only
// when all those lookahead places before it are done, and have not stopped
// the measurement. Lookahead is trialLookahead while candidates are winning
// and drops to 1 after a miss so no speculative candidate launches past a
// pending second miss (doc/gemini-review.eml D3).
func runTrials(n, slots int, trial func(i int) (dictTrial, error)) (int, float64, error) {
	trials := make([]dictTrial, n)
	type result struct {
		i   int
		t   dictTrial
		err error
	}
	results := make(chan result)
	done := make([]bool, n)
	next, running, prefix := 0, 0, 0
	var firstErr error
	best, bestNet, misses, stop := 0, 0.0, 0, false
	for {
		lookahead := trialLookahead
		if misses > 0 {
			lookahead = 1
		}
		for !stop && firstErr == nil && next < n && next < prefix+lookahead && running < slots {
			go func(i int) {
				t, err := trial(i)
				results <- result{i, t, err}
			}(next)
			next, running = next+1, running+1
		}
		if running == 0 {
			break
		}
		r := <-results
		running--
		done[r.i], trials[r.i] = true, r.t
		if r.err != nil && firstErr == nil {
			firstErr = r.err
		}
		for prefix < n && done[prefix] {
			prefix++
		}
		best, bestNet, misses, stop = evalTrials(trials[:prefix])
	}
	if firstErr != nil {
		return 0, 0, firstErr
	}
	return best, bestNet, nil
}

// bestTrial walks the trials in order of size, and returns the size with the
// largest net gain, or 0 when none gains. A larger size must add more than
// trialMargin to the best gain: with the trainer of the library's release,
// which is not deterministic, the measurement varies by about 1% from run
// to run (doc/design.eml 4.2), and below that, the smaller dictionary is as
// good and is cheaper.
// It stops immediately when the first candidate (4 KiB) has no positive net
// gain, and otherwise at the second trial in a row that does not improve on
// the best (doc/gemini-review.eml D3).
func bestTrial(trials []dictTrial) (best int, stop bool) {
	best, _, _, stop = evalTrials(trials)
	return best, stop
}

func evalTrials(trials []dictTrial) (best int, bestNet float64, misses int, stop bool) {
	for i, t := range trials {
		if t.ok && t.net > 0 && t.net > bestNet*(1+trialMargin) {
			best, bestNet, misses = t.size, t.net, 0
			continue
		}
		misses++
		if i == 0 || misses == 2 {
			return best, bestNet, misses, true
		}
	}
	return best, bestNet, misses, false
}

// pick keeps the samples that pickSamples chooses within the budget of bytes,
// in their order.
func pick(samples []sample, budget int) []sample {
	cands := make([]candidate, len(samples))
	for i, s := range samples {
		cands[i] = candidate{s.path, s.key, len(s.data)}
	}
	var out []sample
	for _, i := range pickSamples(cands, budget) {
		out = append(out, samples[i])
	}
	return out
}

// newDictID takes a random id that the archive does not use. Ids below
// 32768 are reserved by the zstd format, and zero means "none".
func (w *Writer) newDictID() (uint32, error) {
	for {
		var b [4]byte
		if _, err := dictIDSource(b[:]); err != nil {
			return 0, fmt.Errorf("generating a dictionary id: %w", err)
		}
		id := binary.LittleEndian.Uint32(b[:])&0x7fffffff | 1<<15
		taken := false
		for _, d := range w.index.Dicts {
			taken = taken || d.ID == id
		}
		if !taken {
			return id, nil
		}
	}
}

// dictIDSource gives the random bytes of a dictionary id. A test replaces it,
// to choose the id.
var dictIDSource = rand.Read

// storeDict writes a dictionary blob at the current offset, sealed when the
// archive is encrypted, and lists it in the index.
func (w *Writer) storeDict(id uint32, content []byte) error {
	h := w.newDigest()
	h.Write(content)
	d := format.Dict{
		ID:         id,
		Generation: w.index.Generation,
		Size:       uint32(len(content)),
		Digest:     h.Sum(nil),
		Offset:     uint64(w.off),
	}
	blob := content
	if w.keys != nil {
		salt := make([]byte, crypt.SaltSize)
		if _, err := rand.Read(salt); err != nil {
			return fmt.Errorf("generating a dictionary salt: %w", err)
		}
		key, err := w.keys.DictKey(salt)
		if err != nil {
			return err
		}
		if blob, err = crypt.SealDict(key, id, content); err != nil {
			return err
		}
		d.Enc = &format.EncInfo{Salt: salt}
	}
	n, err := w.f.Write(blob)
	if err != nil {
		return fmt.Errorf("writing a dictionary to %s: %w", w.path, err)
	}
	w.off += int64(n)
	d.Length = uint64(n)
	w.index.Dicts = append(w.index.Dicts, d)
	return nil
}

// switchEncoder replaces the writer's encoder with one that uses the
// dictionary, and points the catalog at an entry that names it. It must run
// before the pipeline starts.
func (w *Writer) switchEncoder(id uint32, content []byte) error {
	enc, err := codec.NewEncoderWith(w.codecName, w.params, codec.EncoderOptions{Concurrency: w.concurrency, Dict: content, MaxChunk: w.chunkSize})
	if err != nil {
		return err
	}
	w.enc.Close()
	w.enc = enc

	// The entry without the dictionary was added for this writer, and no
	// member uses it: take it away again.
	if w.addedCodec {
		w.index.Codecs = w.index.Codecs[:len(w.index.Codecs)-1]
	}
	w.codecRef, w.addedCodec = w.catalogRef(format.CodecSpec{
		Name: w.codecName, Params: enc.Resolved(), Dict: id,
	})
	return nil
}

// catalogRef returns the position of spec in the catalog, and adds it when it
// is not there. added reports that it was added.
func (w *Writer) catalogRef(spec format.CodecSpec) (ref int, added bool) {
	for i, c := range w.index.Codecs {
		if format.SameCodec(c, spec) {
			return i, false
		}
	}
	w.index.Codecs = append(w.index.Codecs, spec)
	return len(w.index.Codecs) - 1, true
}

// newestDict is the dictionary of the latest generation. Of two in one
// generation, the later in the list wins.
func newestDict(dicts []format.Dict) (format.Dict, bool) {
	var best format.Dict
	found := false
	for _, d := range dicts {
		if !found || d.Generation >= best.Generation {
			best, found = d, true
		}
	}
	return best, found
}

// loadDict reads a dictionary blob and checks it: the tag when it is sealed,
// the size, the digest, and the id that the dictionary carries. Each failure
// is damage (exit 3).
func loadDict(f io.ReaderAt, keys *crypt.Keys, encrypted bool, d format.Dict) ([]byte, error) {
	raw := make([]byte, d.Length)
	if _, err := f.ReadAt(raw, int64(d.Offset)); err != nil {
		return nil, fmt.Errorf("reading dictionary %d: %w", d.ID, err)
	}
	content := raw
	switch {
	case d.Enc != nil:
		if keys == nil {
			return nil, fmt.Errorf("dictionary %d is encrypted and no passphrase was supplied", d.ID)
		}
		key, err := keys.DictKey(d.Enc.Salt)
		if err != nil {
			return nil, fmt.Errorf("%w: dictionary %d: %v", format.ErrCorruptIndex, d.ID, err)
		}
		if content, err = crypt.OpenDict(key, d.ID, raw); err != nil {
			return nil, err
		}
	case encrypted:
		return nil, fmt.Errorf("%w: dictionary %d is unsealed in an encrypted archive", format.ErrCorruptIndex, d.ID)
	}
	if len(content) != int(d.Size) {
		return nil, fmt.Errorf("%w: dictionary %d is %d bytes, the index says %d",
			format.ErrCorruptIndex, d.ID, len(content), d.Size)
	}
	h := newDigest(keys)
	h.Write(content)
	if subtle.ConstantTimeCompare(h.Sum(nil), d.Digest) != 1 {
		return nil, fmt.Errorf("%w: dictionary %d failed its digest check", format.ErrChecksum, d.ID)
	}
	if id, err := codec.DictID("zstd", content); err != nil || id != d.ID {
		return nil, fmt.Errorf("%w: dictionary %d carries the id %d (%v)", format.ErrCorruptData, d.ID, id, err)
	}
	return content, nil
}

// dictFor returns the dictionary that a member's codec names, or nil. The
// reader keeps each one that it loads, for the other members that use it.
func (r *Reader) dictFor(m *format.Member) ([]byte, error) {
	if m.Codec < 0 || m.Codec >= len(r.index.Codecs) {
		return nil, nil
	}
	id := r.index.Codecs[m.Codec].Dict
	if id == 0 {
		return nil, nil
	}
	r.dictMu.Lock()
	defer r.dictMu.Unlock()
	if content, ok := r.dicts[id]; ok {
		return content, nil
	}
	for _, d := range r.index.Dicts {
		if d.ID != id {
			continue
		}
		content, err := loadDict(r.f, r.keys, r.hdr.Encrypted(), d)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", r.path, err)
		}
		if r.dicts == nil {
			r.dicts = map[uint32][]byte{}
		}
		r.dicts[id] = content
		return content, nil
	}
	// format.Index.Validate refuses this; it is here for a caller that built
	// an index by hand.
	return nil, fmt.Errorf("%w: codec %d names dictionary %d, which the index does not hold",
		format.ErrCorruptIndex, m.Codec, id)
}

// sampleTree is the pass before a create or an append (doc/design.eml 4.2).
// It walks the paths with the same filters as the real walk, and takes the
// start of each regular file. Over the budget, it takes the files that a hash
// of the archive path chooses, so that the choice of samples depends only on
// the tree. The dictionary from these samples can still change from run to
// run, with the trainer of the library's release (doc/design.eml 4.2). An
// error here is not reported: the real walk meets the same file and reports
// it there.
//
// It walks two times. The first walk records the paths and the sizes of the
// files, which decide the choice. A path that the walk gives more than once
// counts once. The second reads the files that are chosen, by the key of
// their path, each once. A file is read while the walk holds its directory,
// as the capture reads it, so that a directory that became a link does not
// put another file into the dictionary (doc/Security_Audit.eml, finding 11).
// A tree that changes between the two walks costs ratio only.
func sampleTree(w *Writer, cfg CreateConfig, budget int) ([]sample, int, error) {
	oldArchive, oldErr := os.Stat(cfg.Archive)
	walkFiles := func(visit func(e entry, n int)) {
		wk := newWalker(walkOptions{
			baseDir:       cfg.BaseDir,
			dereference:   cfg.Dereference,
			exclude:       cfg.Exclude,
			regex:         cfg.Regex,
			excludeRegex:  cfg.ExcludeRegex,
			oneFileSystem: cfg.OneFileSystem,
			// The walk that archives reports what cannot be read; the
			// sample goes on without it.
			onError: func(string, error) error { return nil },
		}, func(e entry) error {
			if e.Kind != kindFile || e.Info.Size() == 0 || e.Info.Size() > sampleMaxFile ||
				w.SameFile(e.Info) || (oldErr == nil && os.SameFile(e.Info, oldArchive)) {
				return nil
			}
			visit(e, int(min(e.Info.Size(), sampleSize)))
			return nil
		})
		for _, p := range cfg.Paths {
			wk.Walk(p)
		}
	}

	var cands []candidate
	total := 0
	seen := map[string]bool{}
	walkFiles(func(e entry, n int) {
		if seen[e.Stored] {
			return
		}
		seen[e.Stored] = true
		cands = append(cands, candidate{e.Stored, pathKey(e.Stored), n})
		total += n
	})
	picked := map[string]bool{}
	for _, i := range pickSamples(cands, budget) {
		picked[cands[i].path] = true
	}

	type contentID struct {
		size int64
		hash uint64
	}
	seenContent := map[contentID]bool{}
	var samples []sample
	pickedBytes, uniqueBytes := 0, 0
	walkFiles(func(e entry, n int) {
		if !picked[e.Stored] {
			return
		}
		delete(picked, e.Stored) // a path that the walk gives again is read once
		// As the capture does: a link put there after the walk is not
		// followed, or its target would go into the dictionary.
		f, err := openWalked(e)
		if err != nil {
			return
		}
		buf := make([]byte, n)
		got, _ := io.ReadFull(f, buf)
		f.Close()
		if got > 0 {
			pickedBytes += got
			if !cfg.NoDedup {
				h := fnv.New64a()
				h.Write(buf[:got])
				cid := contentID{size: e.Info.Size(), hash: h.Sum64()}
				if seenContent[cid] {
					return
				}
				seenContent[cid] = true
				uniqueBytes += got
			}
			samples = append(samples, newSample(e.Stored, buf[:got]))
		}
	})
	if !cfg.NoDedup && pickedBytes > 0 && uniqueBytes < pickedBytes {
		total = max(uniqueBytes, int(float64(total)*float64(uniqueBytes)/float64(pickedBytes)))
	}
	return samples, total, nil
}

// sampleMembers is the pass before --recompress with a dictionary: the start
// of each kept member's content, decoded. Members that share content with
// another (m.Data != 0) or exceed sampleMaxFile are skipped (doc/gemini-review.eml D1).
func sampleMembers(r *Reader, keep []format.Member, budget int) ([]sample, int, error) {
	var members []format.Member
	var cands []candidate
	total := 0
	for _, m := range keep {
		if m.Type.HasPayload() && m.Data == 0 && m.PayloadSize() > 0 && m.PayloadSize() <= sampleMaxFile {
			members = append(members, m)
			n := int(min(m.PayloadSize(), sampleSize))
			cands = append(cands, candidate{m.Path, pathKey(m.Path), n})
			total += n
		}
	}
	var samples []sample
	for _, i := range pickSamples(cands, budget) {
		s := &sampleWriter{buf: make([]byte, 0, cands[i].size)}
		if err := r.WriteMember(&members[i], s); err != nil && !errors.Is(err, errEnoughSample) {
			return nil, 0, err
		}
		samples = append(samples, newSample(members[i].Path, s.buf))
	}
	return samples, total, nil
}

// candidate is a file that may be sampled: its path, the key of its path, and
// the size of its sample.
type candidate struct {
	path string
	key  uint64
	size int
}

// pickSamples chooses which of the files to sample: all of them, or, in the
// order of their keys mixed with seedBudget, each one that still fits in the
// budget of bytes. A file that does not fit is skipped, and the next may fit.
// Equal mixed keys go in the order of the paths. It returns the positions of
// the chosen files in cands, in ascending order, which is the walk order. The
// choice depends on the paths and the sizes, and not on their order.
func pickSamples(cands []candidate, budget int) []int {
	order := make([]int, len(cands))
	for i := range order {
		order[i] = i
	}
	slices.SortFunc(order, func(a, b int) int {
		return cmp.Or(
			cmp.Compare(mixKey(cands[a].key, seedBudget), mixKey(cands[b].key, seedBudget)),
			strings.Compare(cands[a].path, cands[b].path))
	})
	var out []int
	used := 0
	for _, i := range order {
		if used+cands[i].size > budget {
			if used > 0 {
				break
			}
			continue
		}
		used += cands[i].size
		out = append(out, i)
	}
	slices.Sort(out)
	return out
}

// sampleWriter keeps the first cap(buf) bytes, then stops the decode.
type sampleWriter struct{ buf []byte }

func (s *sampleWriter) Write(p []byte) (int, error) {
	room := cap(s.buf) - len(s.buf)
	if len(p) >= room {
		s.buf = append(s.buf, p[:room]...)
		return room, errEnoughSample
	}
	s.buf = append(s.buf, p...)
	return len(p), nil
}

// warnOf is the Warn of a reporter, or nil.
func warnOf(rep Reporter) func(string, ...any) {
	if rep == nil {
		return nil
	}
	return rep.Warn
}
