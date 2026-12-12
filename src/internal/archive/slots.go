package archive

import (
	"sync"
	"sync/atomic"
)

// slotPool shares the CPU slots of a decode among its workers
// (doc/design.eml 8.3). A run has as many slots as the memory bound lets it
// have workers, and one slot costs what one worker costs: two buffers of a
// chunk and a decoder. A worker holds a slot while it works, and gives it
// back when it has no more work. A member of several chunks takes the free
// slots for helpers that decode chunks ahead of the writer
// (memberCopy.parallel), so that a few large members use all the CPUs, and
// the memory stays at the number of slots times what one costs.
type slotPool struct {
	mu    sync.Mutex
	total int
	free  int
	peak  int // the most slots that were held at once
	// spare holds the buffers of helpers that ended, for the next helper.
	// There are never more than total of them.
	spare []*chunkBuffers
	// held is the count of the buffers of the Reader (Reader.bufHeld), or
	// nil. The spare ones are in it, and are taken out when they are dropped.
	held *atomic.Int64
	// reader is the Reader that held belongs to, or nil. A test reads its
	// bufPeak.
	reader *Reader
}

// chunkBuffers are the two buffers of a worker: the chunk as it is read, and
// the chunk as it is decoded.
type chunkBuffers struct{ raw, plain []byte }

// newSlotPool makes a pool of total slots, free of which are not held.
func newSlotPool(total, free int) *slotPool {
	return &slotPool{total: total, free: free, peak: total - free}
}

// runPoolHook is called with each pool that a run makes. A test sets it.
var runPoolHook func(*slotPool)

// newRunPool is newSlotPool for a run of extract, extract to stdout or verify.
func newRunPool(r *Reader, total, free int) *slotPool {
	p := newSlotPool(total, free)
	p.held, p.reader = &r.bufHeld, r
	if runPoolHook != nil {
		runPoolHook(p)
	}
	return p
}

// tryTake takes up to n free slots, without waiting, and returns how many it
// took.
func (p *slotPool) tryTake(n int) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n = max(0, min(n, p.free))
	p.free -= n
	p.peak = max(p.peak, p.total-p.free)
	return n
}

// give puts n slots back.
func (p *slotPool) give(n int) {
	p.mu.Lock()
	p.free += n
	p.mu.Unlock()
}

// release gives back the slot of a worker that has no more work, and its
// buffers, which a helper that takes the slot uses again.
func (p *slotPool) release(set *decoderSet) {
	if set.raw != nil || set.plain != nil {
		p.giveBuffers(&chunkBuffers{set.raw, set.plain})
		set.raw, set.plain = nil, nil
	}
	p.give(1)
}

// takeBuffers returns the buffers of an earlier helper, or new empty ones.
func (p *slotPool) takeBuffers() *chunkBuffers {
	p.mu.Lock()
	defer p.mu.Unlock()
	if n := len(p.spare); n > 0 {
		b := p.spare[n-1]
		p.spare = p.spare[:n-1]
		return b
	}
	return &chunkBuffers{}
}

// giveBuffers keeps the buffers of a helper that ended, and those of a worker
// that ended, which reach it through release.
func (p *slotPool) giveBuffers(b *chunkBuffers) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.spare) < p.total {
		p.spare = append(p.spare, b)
		return
	}
	p.forget(b)
}

// forget takes the buffers out of the count, when they go to the collector.
func (p *slotPool) forget(b *chunkBuffers) {
	if p.held != nil {
		p.held.Add(-int64(cap(b.raw) + cap(b.plain)))
	}
}

// drain drops the spare buffers, at the end of the run.
func (p *slotPool) drain() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, b := range p.spare {
		p.forget(b)
	}
	p.spare = nil
}
