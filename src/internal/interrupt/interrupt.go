// Package interrupt undoes work in progress when a signal ends the program
// (doc/design.eml 9.12, doc/Security_Audit_Pass_2.eml finding 40). Without
// it, Ctrl-C ends the process at once, and no deferred call runs: the
// temporary file of a create or a rewrite stays beside the archive, and a
// passphrase prompt leaves the echo of the terminal off.
//
// The code that starts such work registers a function that undoes it, with
// Add, and removes it when the work is done. Catch, from main, makes
// SIGINT, SIGTERM and SIGHUP run the registered functions, and then end the
// program with the signal.
package interrupt

import (
	"os"
	"os/signal"
	"slices"
	"sync"
	"syscall"
)

var (
	mu       sync.Mutex
	next     uint64
	cleanups = map[uint64]func(){}
)

// Add registers f, which runs if a signal ends the program. The function
// that it returns removes f again. Call it when the work that f undoes is
// done, or undone in the normal way. f must be quick, and must not call Add
// or the function that it returns.
func Add(f func()) (remove func()) {
	mu.Lock()
	defer mu.Unlock()
	id := next
	next++
	cleanups[id] = f
	return func() {
		mu.Lock()
		defer mu.Unlock()
		delete(cleanups, id)
	}
}

// Cleanup runs each registered function, the last one first, and removes
// them. The signal handler calls it, and the tests call it in place of a
// signal.
func Cleanup() {
	mu.Lock()
	defer mu.Unlock()
	runAll()
}

// Pending reports how many functions are registered. The tests use it to
// find a function that stays after its work is done.
func Pending() int {
	mu.Lock()
	defer mu.Unlock()
	return len(cleanups)
}

// runAll runs and removes the registered functions. mu is locked.
func runAll() {
	ids := make([]uint64, 0, len(cleanups))
	for id := range cleanups {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range slices.Backward(ids) {
		f := cleanups[id]
		delete(cleanups, id)
		f()
	}
}

// signals are the signals that Catch handles: Ctrl-C, kill, and the hang-up
// of the terminal.
var signals = []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP}

// die ends the program with s. Only a test changes it.
var die = dieOf

// toCatch gives the signals of signals that are not ignored. A signal that
// the program started with ignored stays ignored: a job that nohup started
// keeps running when the terminal hangs up, and a job in the background of
// a script is not ended by Ctrl-C.
func toCatch() []os.Signal {
	var caught []os.Signal
	for _, s := range signals {
		if !signal.Ignored(s) {
			caught = append(caught, s)
		}
	}
	return caught
}

// Catch makes each signal of toCatch run the registered functions and then
// end the program with that signal. The function that it returns stops the
// handling.
func Catch() (stop func()) {
	c := make(chan os.Signal, 1)
	signal.Notify(c, toCatch()...)
	done := make(chan struct{})
	go func() {
		select {
		case s := <-c:
			// Notify gives only the signals of toCatch, which are each a
			// syscall.Signal.
			handle(s.(syscall.Signal))
		case <-done:
		}
	}()
	return func() {
		signal.Stop(c)
		close(done)
	}
}

// handle runs the registered functions and ends the program with s. mu
// stays locked until the end, so no new work registers, and no work that is
// done removes its function, while the functions run. A rename that commits
// a new archive is one call: the function then finds no temporary file.
func handle(s syscall.Signal) {
	mu.Lock()
	defer mu.Unlock() // only a test returns from die
	runAll()
	die(s)
}

// exitCode is the exit status that a shell shows for s: 128 and the
// number of the signal, so 130 for SIGINT, 143 for SIGTERM and 129 for
// SIGHUP.
func exitCode(s syscall.Signal) int {
	return 128 + int(s)
}
