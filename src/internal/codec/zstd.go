package codec

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/klauspost/compress/dict"
	"github.com/klauspost/compress/zstd"
)

func init() { Register(zstdFactory{}) }

// zstd parameter ranges. The level range matches the zstd command line so a
// number a user already knows means the same thing here.
//
// The library has four speeds, not 22 levels, in v1.20.5: 1-2 is its fastest,
// 3-5 its default, 6-9 better, and 10-22 best (EncoderLevelFromZstd). Thus 12
// and 19 give the same archive. A later version of the library adds a fifth
// speed, ultra, for 18 to 22. It is about 2 to 8 times as long to create as
// best, depending on the settings, and about 1% smaller, so with it 19 gives
// another archive than 12. The speed tables (zstdSpeeds) are keyed by the
// speed's name, so this code builds with both, and a speed that is not in
// them is an error.
//
// The default is 12, the best speed: about 5% smaller than 3 on source code,
// and about 3.4 times slower to create, with the same extraction speed
// (doc/design.eml 10.2). 12 rather than 19, so that it stays a sensible level
// if the library gains finer ones.
const (
	zstdLevelMin, zstdLevelMax, zstdLevelDefault = 1, 22, 12
	zstdLongMin, zstdLongMax                     = 10, 30
	// zstdLongBare is the window of zstd --long given alone.
	zstdLongBare = 27

	// Dictionary sizes (doc/design.eml 4.2). Alone, train lets the writer
	// choose the size from the files.
	zstdTrainMin, zstdTrainMax = 4 << 10, 1 << 20
	zstdTrainAuto              = "auto"
	// zstdDictMagic starts every dictionary in the zstd format, and the
	// dictionary id follows it.
	zstdDictMagic = 0xEC30A437
)

type zstdFactory struct{}

func (zstdFactory) Name() string { return "zstd" }

func (zstdFactory) Describe() Spec {
	return Spec{
		Name:        "zstd",
		Description: "Zstandard: the default, good ratio at high speed",
		Params: []ParamSpec{
			{
				Name:        "level",
				Description: "compression level, as on the zstd command line",
				Default:     fmt.Sprint(zstdLevelDefault),
				Min:         zstdLevelMin, Max: zstdLevelMax,
			},
			{
				Name:        "long",
				Description: "window log: the window is 2^long bytes, improving ratio on large files; a window larger than the chunk has no effect",
				Default:     Off,
				Min:         zstdLongMin, Max: zstdLongMax,
				Bare: fmt.Sprint(zstdLongBare),
			},
			{
				Name:        "train",
				Description: "train a dictionary of this many bytes from the files first, and store it in the archive: many small, similar files compress better; auto measures the best size on the files",
				Default:     Off,
				Min:         zstdTrainMin, Max: zstdTrainMax,
				Bare: zstdTrainAuto,
			},
		},
	}
}

func (f zstdFactory) validateParams(p Params) error {
	if _, err := intParam(p, "level", zstdLevelDefault, zstdLevelMin, zstdLevelMax); err != nil {
		return err
	}
	if _, err := f.trainSize(p); err != nil {
		return err
	}
	_, _, err := f.window(p)
	return err
}

func (f zstdFactory) NewEncoder(p Params, concurrency int) (Encoder, error) {
	return f.newEncoderWith(p, EncoderOptions{Concurrency: concurrency})
}

// newEncoderWith builds the encoder, with a dictionary when o.Dict is not nil.
// The train key is checked here but does not change the encoder: the writer
// trains the dictionary and hands it in (doc/design.eml 4.2).
func (f zstdFactory) newEncoderWith(p Params, o EncoderOptions) (Encoder, error) {
	concurrency, dictionary := o.Concurrency, o.Dict
	spec := f.Describe()
	if err := checkParams(p, spec); err != nil {
		return nil, err
	}

	level, err := intParam(p, "level", zstdLevelDefault, zstdLevelMin, zstdLevelMax)
	if err != nil {
		return nil, err
	}
	long, err := intParam(p, "long", 0, zstdLongMin, zstdLongMax)
	if err != nil {
		return nil, err
	}
	if _, err := f.trainSize(p); err != nil {
		return nil, err
	}

	opts := []zstd.EOption{
		zstd.WithEncoderLevel(zstd.EncoderLevelFromZstd(level)),
		// Each library encoder is built with one state, and zstdEncoder
		// makes them as workers need them (doc/design.eml 8.2). With a
		// concurrency of N, the library makes all N states at the first
		// call, and a create of one small file held 24 of them.
		zstd.WithEncoderConcurrency(1),
	}
	resolved := map[string]any{"level": level}
	window := 0 // the library's own, for the level
	if _, ok := p["long"]; ok {
		window = 1 << long
		resolved["long"] = long
	}
	// No match reaches back past the start of its chunk (doc/design.eml 4),
	// so a window larger than the chunk holds nothing, but the library
	// allocates it: 300 MB for each state at long=27. A window of the chunk,
	// rounded up to a power of 2, gives the same result.
	w, err := zstdWindow(window, level, o.MaxChunk)
	if err != nil {
		return nil, err
	}
	if w != window || window != 0 {
		opts = append(opts, zstd.WithWindowSize(w))
	}
	if dictionary != nil {
		opts = append(opts, zstd.WithEncoderDict(dictionary))
	}

	// The first encoder is built now, to refuse bad options here. It holds
	// no state until its first call.
	first, err := zstd.NewWriter(nil, opts...)
	if err != nil {
		return nil, fmt.Errorf("zstd encoder: %w", err)
	}
	statesMade.Add(1)
	return &zstdEncoder{
		opts:     opts,
		tokens:   make(chan struct{}, max(1, concurrency)),
		used:     map[*zstd.Encoder]bool{},
		all:      []*zstd.Encoder{first},
		free:     []*zstd.Encoder{first},
		resolved: resolved,
	}, nil
}

func (f zstdFactory) NewDecoder(maxPlain int) (Decoder, error) {
	return f.newDictDecoder(maxPlain, nil)
}

// newDictDecoder builds the decoder, with a dictionary when dict is not nil.
// A frame names the id of its dictionary, and the decoder refuses a frame
// that names another, so a wrong dictionary is damage, not wrong output.
func (zstdFactory) newDictDecoder(maxPlain int, dictionary []byte) (Decoder, error) {
	// The bound goes into the decoder itself: a frame that would exceed it is
	// refused while decoding, not after the memory has been handed over.
	// The library also refuses a window larger than the bound, so a frame
	// that asks for a window of more than max(1 MiB, the chunk size) is
	// damage (doc/format.md 6).
	maxMem := max(uint64(maxPlain), 1<<20)

	opts := []zstd.DOption{
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderMaxMemory(maxMem),
	}
	if dictionary != nil {
		opts = append(opts, zstd.WithDecoderDicts(dictionary))
	}
	dec, err := zstd.NewReader(nil, opts...)
	if err != nil {
		return nil, fmt.Errorf("zstd decoder: %w", err)
	}
	return &zstdDecoder{dec: dec, maxPlain: maxPlain}, nil
}

// statesMade counts the library encoders that zstdEncoders have made, each
// with at most one state. A test reads it with EncodersMade.
var statesMade atomic.Int64

// EncodersMade is the number of zstd library encoders made so far, in this
// process. Each holds at most one state, and none until its first call. It
// tells a test that states are made on demand.
func EncodersMade() int64 { return statesMade.Load() }

// zstdEncoder is a pool of library encoders, each with one state, of at most
// cap(tokens). The pool makes an encoder when a call finds none free, so the
// states exist only for the calls that run at the same time. The output does
// not depend on which encoder takes a call: EncodeAll starts each frame
// from a reset state.
type zstdEncoder struct {
	opts     []zstd.EOption
	tokens   chan struct{} // one for each call in progress
	resolved map[string]any

	mu     sync.Mutex
	all    []*zstd.Encoder // every encoder made, to close
	free   []*zstd.Encoder
	used   map[*zstd.Encoder]bool // encoders that took a call: only they hold a state
	closed bool
}

// take returns a free encoder, or makes one.
func (z *zstdEncoder) take() (*zstd.Encoder, error) {
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.closed {
		return nil, errors.New("zstd: the encoder is closed")
	}
	if n := len(z.free); n > 0 {
		e := z.free[n-1]
		z.free = z.free[:n-1]
		z.used[e] = true
		return e, nil
	}
	e, err := zstd.NewWriter(nil, z.opts...)
	if err != nil {
		return nil, fmt.Errorf("zstd encoder: %w", err)
	}
	statesMade.Add(1)
	z.all = append(z.all, e)
	z.used[e] = true
	return e, nil
}

func (z *zstdEncoder) put(e *zstd.Encoder) {
	z.mu.Lock()
	z.free = append(z.free, e)
	z.mu.Unlock()
}

// Encode is safe for concurrent use: EncodeAll is stateless across calls. A
// call over the concurrency waits.
func (z *zstdEncoder) Encode(dst, src []byte) ([]byte, error) {
	z.tokens <- struct{}{}
	defer func() { <-z.tokens }()
	e, err := z.take()
	if err != nil {
		return nil, err
	}
	defer z.put(e)
	return e.EncodeAll(src, dst), nil
}

// made is the number of library encoders that have taken a call. A new one
// holds no state until then.
func (z *zstdEncoder) made() int {
	z.mu.Lock()
	defer z.mu.Unlock()
	return len(z.used)
}

func (z *zstdEncoder) Resolved() map[string]any { return z.resolved }

func (z *zstdEncoder) Close() error {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.closed = true
	var errs []error
	for _, e := range z.all {
		errs = append(errs, e.Close())
	}
	z.all, z.free, z.used = nil, nil, nil
	return errors.Join(errs...)
}

type zstdDecoder struct {
	dec      *zstd.Decoder
	maxPlain int
}

func (z *zstdDecoder) Decode(dst, src []byte, plainSize int) ([]byte, error) {
	if plainSize > z.maxPlain {
		return nil, fmt.Errorf("zstd: chunk claims %d bytes, more than the %d permitted",
			plainSize, z.maxPlain)
	}

	// Size the destination to what the index promises, so the common case
	// does not reallocate.
	start := len(dst)
	if cap(dst)-start < plainSize {
		grown := make([]byte, start, start+plainSize)
		copy(grown, dst)
		dst = grown
	}

	// DecodeAll decodes each frame that it finds, so it does not prove that
	// the chunk is one frame (doc/format.md 6).
	if n, err := zstdFrameLen(src); err != nil {
		return nil, fmt.Errorf("zstd: %w", err)
	} else if n != len(src) {
		return nil, fmt.Errorf("zstd: %d bytes after the compressed stream", len(src)-n)
	}
	out, err := z.dec.DecodeAll(src, dst[:start])
	if err != nil {
		return nil, fmt.Errorf("zstd: %w", err)
	}
	if got := len(out) - start; got != plainSize {
		return nil, fmt.Errorf("zstd: chunk decoded to %d bytes, index says %d", got, plainSize)
	}
	return out, nil
}

// zstdFrameLen gives the length of the frame at the start of src, from its
// header and the headers of its blocks (RFC 8878, section 3.1.1). It does
// not decode the blocks. A skippable frame is refused: a chunk holds one
// frame of content.
func zstdFrameLen(src []byte) (int, error) {
	var h zstd.Header
	if err := h.Decode(src); err != nil {
		return 0, err
	}
	if h.Skippable {
		return 0, errors.New("a skippable frame")
	}
	n := h.HeaderSize
	for last := false; !last; {
		if len(src)-n < 3 {
			return 0, errors.New("the frame ends in a block header")
		}
		bh := uint32(src[n]) | uint32(src[n+1])<<8 | uint32(src[n+2])<<16
		n += 3
		last = bh&1 != 0
		size := int(bh >> 3)
		switch bh >> 1 & 3 {
		case 1: // RLE: one byte, repeated size times
			size = 1
		case 3:
			return 0, errors.New("a block of the reserved type")
		}
		if len(src)-n < size {
			return 0, errors.New("the frame ends in a block")
		}
		n += size
	}
	if h.HasCheckSum {
		if len(src)-n < 4 {
			return 0, errors.New("the frame ends in its checksum")
		}
		n += 4
	}
	return n, nil
}

func (z *zstdDecoder) Close() error {
	z.dec.Close()
	return nil
}

// zstdWindow is the window that the encoder uses: the one asked for (0: the
// library's for the level), but no larger than a chunk needs. The library
// takes a power of 2 from 1 KiB to 512 MiB.
func zstdWindow(window, level, maxChunk int) (int, error) {
	speed, err := zstdSpeedOf(level)
	if err != nil {
		return 0, err
	}
	if window == 0 {
		window = speed.window
	}
	if maxChunk > 0 {
		need := 1 << 10
		for need < maxChunk && need < 1<<29 {
			need <<= 1
		}
		window = min(window, need)
	}
	return window, nil
}

// zstdSpeed is what eictar knows about one speed of the library: its window,
// and the memory of one encoder state (see encodeMemory).
type zstdSpeed struct {
	window int // the library's default window
	// base is the memory of a state beyond two buffers of the window, for a
	// window of 4 MiB or less. wideBase is the same for a larger window, when
	// that is not the same as base: the tables of ultra grow with the window.
	base, wideBase int64
	// dict is the memory that a dictionary adds.
	dict int64
}

// zstdSpeeds has one row for each speed of the library, by the name that it
// gives the speed. It is keyed by name, not by the library's constants, so
// that this code builds with a release that does not have all the speeds
// (ultra comes after v1.20.5). A speed that is not here is an error
// (zstdSpeedOf), not a guess. TestZstdSpeedsAreKnown checks every level.
var zstdSpeeds = map[string]zstdSpeed{
	"fastest": {window: 4 << 20, base: 1 << 20, dict: 1 << 20},
	"default": {window: 4 << 20, base: 4 << 20, dict: 2 << 20},
	"better":  {window: 4 << 20, base: 7 << 20, dict: 5 << 20},
	"best":    {window: 8 << 20, base: 36 << 20, dict: 36 << 20},
	"ultra":   {window: 8 << 20, base: 52 << 20, wideBase: 84 << 20, dict: 11 << 20},
}

// zstdSpeedOf is the row of the speed that the library gives a level.
func zstdSpeedOf(level int) (zstdSpeed, error) {
	name := zstd.EncoderLevelFromZstd(level).String()
	s, ok := zstdSpeeds[name]
	if !ok {
		return zstdSpeed{}, fmt.Errorf("parameter level: the zstd library gives level %d the speed %q, which this program does not know", level, name)
	}
	return s, nil
}

// encodeMemory is what one encoder state holds, from measurements: a base for
// each speed of the library, and two buffers of the window (doc/design.eml
// 8.2). At level 12 with 4 MiB chunks, it is 44 MB. The heap of a state with
// 4 MiB chunks, after two calls, was 8.7 MiB at the fastest speed, 11.3 MiB at
// the default, 14.1 MiB at the better, and 43.9 MiB at the best, and the
// bases are those numbers less the two windows, rounded up. With a dictionary,
// the library keeps tables for it beside the tables of the state, and the
// heap grew by 0.5, 1.5, 4.4 and 35 MB (a dictionary of 64 KiB or 1 MiB, the
// same growth for both). The extra is that, rounded up.
//
// Ultra was measured the same way with the fork of the library that has it, in
// a later pass: 57.4 MiB with a window of 4 MiB, 97.4 MiB with a window of 8
// MiB, and 9.4 MiB more with a dictionary of 1 MiB (0.9 with one of 64 KiB).
// The same program gave 42.6 MiB for the best speed, 1.3 MiB below the first
// pass, so 1.3 MiB is added before the round up. The tables of ultra grow with
// the window, up to 8 MiB, and the best speed does not. A later check on
// .gocache input, to 50 frames, found the ultra state about 1 MiB above the
// two-call numbers, so the rows are steady-state numbers after many frames:
// 52 MiB, 84 MiB with a window above 4 MiB, and 11 MiB for a dictionary of 1
// MiB. The library's note of 80 MB more with a dictionary is for dictionaries
// up to 8 MiB, and eictar caps them at 1 MiB.
func (zstdFactory) encodeMemory(p Params, maxChunk int, dict bool) (int64, error) {
	level, err := intParam(p, "level", zstdLevelDefault, zstdLevelMin, zstdLevelMax)
	if err != nil {
		return 0, err
	}
	long, err := intParam(p, "long", 0, zstdLongMin, zstdLongMax)
	if err != nil {
		return 0, err
	}
	window := 0
	if _, ok := p["long"]; ok {
		window = 1 << long
	}
	speed, err := zstdSpeedOf(level)
	if err != nil {
		return 0, err
	}
	w, err := zstdWindow(window, level, maxChunk)
	if err != nil {
		return 0, err
	}
	base := speed.base
	if w > 4<<20 && speed.wideBase != 0 {
		base = speed.wideBase
	}
	if dict {
		base += speed.dict
	}
	return base + 2*int64(w), nil
}

// window is the long window that p asks for, or 0 when p does not set long.
func (zstdFactory) window(p Params) (int, string, error) {
	if _, ok := p["long"]; !ok {
		return 0, "", nil
	}
	long, err := intParam(p, "long", 0, zstdLongMin, zstdLongMax)
	if err != nil {
		return 0, "", err
	}
	return 1 << long, "window", nil
}

// trainSize reads the train key: 0 when it is absent, and TrainAuto when it
// is auto.
func (zstdFactory) trainSize(p Params) (int, error) {
	raw, ok := p["train"]
	if !ok {
		return 0, nil
	}
	if raw == zstdTrainAuto {
		return TrainAuto, nil
	}
	n, err := parseSize(raw)
	if err != nil {
		return 0, fmt.Errorf("parameter train: %w", err)
	}
	if n < zstdTrainMin || n > zstdTrainMax {
		return 0, fmt.Errorf("parameter train: %d bytes is out of range %d..%d", n, zstdTrainMin, zstdTrainMax)
	}
	return n, nil
}

// train makes a dictionary in the zstd format, of at most size bytes in all.
// The trainer of klauspost/compress/dict is experimental, and it can fail,
// or panic, on small or uniform input; either way the result is "no
// dictionary".
//
// The trainer's size is that of the dictionary's content. The header and the
// entropy tables come on top, about 100 bytes, so a dictionary asked for at
// the 1 MiB limit came out above it. When the result is too large, the
// trainer runs again with the content smaller by the excess.
func (f zstdFactory) train(p Params, samples [][]byte, size int, id uint32) ([]byte, error) {
	level, err := intParam(p, "level", zstdLevelDefault, zstdLevelMin, zstdLevelMax)
	if err != nil {
		return nil, err
	}
	content := size
	for range 4 {
		out, err := f.trainOnce(samples, content, id, level)
		if err != nil {
			return nil, err
		}
		if len(out) <= size {
			return out, nil
		}
		content -= len(out) - size + 64
		if content < zstdTrainMin/2 {
			break
		}
	}
	return nil, fmt.Errorf("the dictionary trainer could not keep the dictionary within %d bytes", size)
}

// The peak live heap of the trainer, for samples of inputBytes and a
// dictionary of dictSize bytes: zstdTrainFixed, plus zstdTrainPerByte times
// the input, plus zstdTrainPerDictByte times the dictionary, which counts at
// most a quarter of the input. The input part is the maps of the hashes of
// the samples. The dictionary part is the entries that the trainer keeps for
// the dictionary, each with two maps. The fixed part is the encoder that the
// trainer uses at the end, and room for the garbage that is not freed yet.
//
// The model holds with the soft memory limit that the writer sets while it
// trains, which is the estimate plus the input (Writer.limitTraining).
// Without it, the garbage of the maps grows more: 721 MiB at 25 MiB with a
// dictionary of 256 KiB, and 1327 MiB at 50 MiB with 512 KiB.
//
// Measured with klauspost/compress v1.20.5 (HashBytes 6, level 3) on 32 KiB
// samples of files of the module cache: the peak of the heap in use less its
// start, in MiB:
//
//	input     dict 4 KiB   dict 110 KiB   dict 1 MiB
//	 1 MiB        41             69            132
//	 4 MiB       154            187            334
//	16 MiB       249            290            607
//	64 MiB       349            347            589
//
// And on text that does not repeat (randomSamples in the tests), with the
// soft limit set, against the estimate, in MiB:
//
//	input / dict    peak   estimate   margin
//	1.6 / 16 KiB      71        169     138%
//	1 / 1 MiB         72        303     320%
//	16 / 1 MiB       699       1038      48%
//	25 / 256 KiB     620        735      19%
//	50 / 512 KiB    1094       1340      22%
//	100 / 1 MiB     1864       2550      37%
//
// The estimate is at least 15% above each value. It is much larger than the
// peak for large inputs, where the maps hold the same hashes many times.
const (
	zstdTrainFixed       = 130 << 20
	zstdTrainPerByte     = 18
	zstdTrainPerDictByte = 620
)

// trainMemory is the estimate of train. It does not depend on the level.
func (zstdFactory) trainMemory(_ Params, inputBytes, dictSize int64) int64 {
	inputBytes = max(inputBytes, 0)
	return zstdTrainFixed + zstdTrainPerByte*inputBytes + zstdTrainPerDictByte*min(max(dictSize, 0), inputBytes/4)
}

// buildZstdDict is the trainer of the library. A test replaces it with one
// that panics: since klauspost/compress v1.20.2, no input that is known
// makes the trainer panic.
var buildZstdDict = dict.BuildZstdDict

// trainOnce trains one dictionary. A panic of the trainer is an error: the
// trainer of v1.20.1 panicked on too little input, and the files are input
// that a user does not choose for the trainer.
func (zstdFactory) trainOnce(samples [][]byte, content int, id uint32, level int) (out []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			out, err = nil, fmt.Errorf("the dictionary trainer failed: %v", r)
		}
	}()
	out, err = buildZstdDict(samples, dict.Options{
		MaxDictSize: content,
		HashBytes:   6,
		ZstdDictID:  id,
		ZstdLevel:   zstd.EncoderLevelFromZstd(level),
	})
	if err != nil {
		return nil, fmt.Errorf("the dictionary trainer failed: %w", err)
	}
	if got, err := (zstdFactory{}).dictID(out); err != nil || got != id {
		return nil, fmt.Errorf("the dictionary trainer made a dictionary with id %d, want %d (%v)", got, id, err)
	}
	return out, nil
}

// dictID reads the id of a dictionary in the zstd format: the magic, then
// the id, both little-endian (RFC 8878, section 5).
func (zstdFactory) dictID(d []byte) (uint32, error) {
	if len(d) < 8 || binary.LittleEndian.Uint32(d) != zstdDictMagic {
		return 0, fmt.Errorf("zstd: not a dictionary in the zstd format")
	}
	return binary.LittleEndian.Uint32(d[4:]), nil
}

// parseSize reads a byte count with an optional unit: 65536, 64K, 64KiB, 1M.
// The units are powers of 1024, as on the rest of the command line.
func parseSize(s string) (int, error) {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 0 {
		return 0, fmt.Errorf("%q is not a size", s)
	}
	n, err := strconv.ParseInt(s[:i], 10, 64)
	if err != nil || n > 1<<40 {
		// The bound keeps a shift below from wrapping into the range.
		return 0, fmt.Errorf("%q is not a size", s)
	}
	switch strings.ToLower(s[i:]) {
	case "", "b":
	case "k", "kb", "kib":
		n <<= 10
	case "m", "mb", "mib":
		n <<= 20
	default:
		return 0, fmt.Errorf("%q has an unknown unit", s)
	}
	if n > math.MaxInt {
		return 0, fmt.Errorf("%q is not a size", s)
	}
	return int(n), nil
}
