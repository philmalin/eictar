package archive

import (
	"fmt"
	"sync"
)

// memberRun is the state that the goroutines of memberCopy.parallel share.
// mu guards all of it. A worker claims the next chunk, decodes it, and
// posts the result. The caller writes the results in order.
type memberRun struct {
	mu   sync.Mutex
	cond *sync.Cond

	next    int // the next chunk that no worker has claimed
	written int // the chunks that are written
	// results[i] is set once chunk i is decoded or has failed.
	results []chunkResult
	// failed is set when a chunk failed: no worker claims another chunk. The
	// chunks before it are claimed, and they finish.
	failed bool
	// stopped is set when the caller returns: the helpers end.
	stopped bool
	helpers int // the helpers that run
}

type chunkResult struct {
	content []byte
	err     error
	done    bool
}

// post stores the result of chunk i, and wakes the caller and the helpers.
// The caller of post holds mu.
func (run *memberRun) post(i int, content []byte, err error) {
	run.results[i] = chunkResult{content, err, true}
	if err != nil {
		run.failed = true
	}
	run.cond.Broadcast()
}

// claim returns the next chunk for a worker, or false when there is none or
// the run is over. The caller of claim holds mu.
func (run *memberRun) claim() (int, bool) {
	if run.stopped || run.failed || run.next >= len(run.results) {
		return 0, false
	}
	run.next++
	return run.next - 1, true
}

// parallel writes the chunks in order, as serial does, while helpers decode
// the chunks after the one that is next. Every goroutine of the member, the
// caller included, holds at most one chunk that is decoded and not yet
// written, in buffers of its own, and does not claim another until that chunk
// is written. So the chunks in memory are at most the slots that the member
// holds: one for the caller, and one for each helper.
//
// The caller reports the same error as serial does, for the first chunk that
// fails, after it wrote the chunks before it and none after: it reads the
// results in order, and a failed chunk stops the claims, not the earlier
// chunks. Before it returns, every helper has ended.
func (mc *memberCopy) parallel() (remaining uint64, err error) {
	jobs, remaining, planErr := mc.plan()
	run := &memberRun{results: make([]chunkResult, len(jobs))}
	run.cond = sync.NewCond(&run.mu)
	pool := mc.set.pool

	var wg sync.WaitGroup
	defer func() {
		run.mu.Lock()
		run.stopped = true
		run.cond.Broadcast()
		run.mu.Unlock()
		wg.Wait()
	}()

	// spawn starts helpers on the free slots, for the chunks that no worker
	// has claimed, and not for more than there are. The caller takes the next
	// chunk itself, and a running helper takes the next one when its own is
	// written.
	spawn := func() {
		run.mu.Lock()
		want := len(jobs) - run.next - 1 - run.helpers
		run.mu.Unlock()
		if want <= 0 {
			return
		}
		n := pool.tryTake(want)
		if n == 0 {
			return
		}
		run.mu.Lock()
		run.helpers += n
		run.mu.Unlock()
		wg.Add(n)
		for range n {
			go func() {
				defer wg.Done()
				mc.helper(run, jobs)
				pool.give(1)
				run.mu.Lock()
				run.helpers--
				run.mu.Unlock()
			}()
		}
	}

	// own is the chunk that this goroutine decoded and the writer has not
	// written; its buffers are free when written is past it.
	own := -1
	run.mu.Lock()
	defer run.mu.Unlock()
	for run.written < len(jobs) {
		if res := run.results[run.written]; res.done {
			if res.err != nil {
				return 0, res.err
			}
			run.mu.Unlock()
			_, werr := mc.out.Write(res.content)
			run.mu.Lock()
			if werr != nil {
				return 0, fmt.Errorf("writing %q: %w", mc.m.Path, werr)
			}
			run.results[run.written] = chunkResult{done: true}
			run.written++
			run.cond.Broadcast()
			continue
		}
		if own < run.written && !run.failed && run.next < len(jobs) {
			run.mu.Unlock()
			spawn()
			run.mu.Lock()
			if i, ok := run.claim(); ok {
				run.mu.Unlock()
				content, raw, plain, failed, err := mc.decodeChunk(i, jobs[i], mc.dec, mc.set.raw, mc.set.plain)
				mc.set.raw, mc.set.plain = raw, plain
				run.mu.Lock()
				if failed {
					mc.decodeFailed = true
				}
				own = i
				run.post(i, content, err)
			}
			continue
		}
		run.cond.Wait()
	}
	if planErr != nil {
		return 0, planErr
	}
	return remaining, nil
}

// helper decodes chunks until there is none to claim, or the run is over, or
// a chunk fails. It has a decoder and buffers of its own.
func (mc *memberCopy) helper(run *memberRun, jobs []chunkJob) {
	pool := mc.set.pool
	dec, err := mc.r.takeDecoder(mc.key, mc.m)
	if err != nil {
		return
	}
	bufs := pool.takeBuffers()
	defer pool.giveBuffers(bufs)
	failed := false
	defer func() {
		if failed {
			dec.Close()
		} else {
			mc.r.giveDecoder(mc.key, dec)
		}
	}()

	run.mu.Lock()
	defer run.mu.Unlock()
	for {
		i, ok := run.claim()
		if !ok {
			return
		}
		run.mu.Unlock()
		var content []byte
		var err error
		content, bufs.raw, bufs.plain, failed, err = mc.decodeChunk(i, jobs[i], dec, bufs.raw, bufs.plain)
		run.mu.Lock()
		run.post(i, content, err)
		if err != nil {
			return
		}
		// The buffers hold the content until the caller wrote it.
		for run.written <= i && !run.stopped {
			run.cond.Wait()
		}
	}
}
