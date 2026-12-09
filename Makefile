# eictar
#
# The toolchain lives at /opt/go and the module cache is kept inside the
# project, so a build touches nothing outside this directory.

# The toolchain. CI and other machines give their own: make check GO=go
GO          ?= /opt/go/bin/go
# An empty GO would run whatever the first word of the recipe names: for
# "$(GO) fmt", the text formatter fmt(1).
ifeq ($(strip $(GO)),)
$(error GO is empty; give the go command, for example GO=go)
endif
export GOMODCACHE := $(CURDIR)/.gocache
# The build cache, which also holds the fuzz corpus. Go's default is
# ~/.cache/go-build, outside the project. CI gives the directories that
# setup-go saves between runs, on the command line: make check GOCACHE=...
export GOCACHE    := $(CURDIR)/.gobuildcache
export GOTOOL     := $(GO)
# Temporary files - t.TempDir(), the test binary build, spill files from
# library callers - stay inside the project too (see CLAUDE.md).
export TMPDIR     := $(CURDIR)/.tmp

BIN      := .build/eictar
PKGS     := ./src/...
# The limit of each package under test. Go gives 10 minutes, and archive
# under -race on the macOS runner took 507 s, then passed 600 s. A hang still
# ends at this limit, not at the limit of the CI job.
TESTTIMEOUT ?= 30m
FUZZTIME ?= 30s

# The memory of a test run. Most tests call CreateArchive with no Workers, so
# the workers are GOMAXPROCS, and the zstd encoder makes a state of about
# 42 MB for each. On 32 CPUs one test binary holds 4.4 GB, or 13 GB and more
# under -race, and go test runs all the packages at once (-p is GOMAXPROCS).
# TESTPROCS is GOMAXPROCS for go test and for the test binaries (the
# operational tests pass it on to eictar), and TESTP the number of packages
# that go test runs at once. Raise them on a machine with the memory.
TESTPROCS ?= 4
TESTP     ?= 8
TESTENV   := GOMAXPROCS=$(TESTPROCS)
# The memory of a fuzz run: the workers of go test -fuzz inherit GOMEMLIMIT.
# FUZZPARALLEL, when set, is the number of workers (-parallel). Default: one
# for each GOMAXPROCS.
FUZZMEMLIMIT ?= 1GiB
FUZZPARALLEL ?=

# The version that --version prints. A local build takes it from git
# describe: 1.0.1 at a tag, 1.0.1-2-g5ccd0ce two commits after it, with
# -dirty for uncommitted changes. Outside a git checkout it is dev. Override
# it for a release:
#   make build VERSION=1.0.0
# The release workflow (.github/workflows/release.yml) sets it from the tag.
VERSION  ?= $(or $(shell git describe --tags --dirty 2>/dev/null | sed 's/^v//'),dev)

# -trimpath keeps local paths out of the binary, which also makes the build
# reproducible. -s -w drop the symbol table and the DWARF debug information:
# the same result as strip(1). Panic stack traces keep their function names
# and lines. A debugger (Delve) needs a build without -s -w.
LDFLAGS    := -s -w -X github.com/philmalin/eictar/src/internal/cli.Version=$(VERSION)
BUILDFLAGS := -trimpath -ldflags="$(LDFLAGS)"

.PHONY: all build release test test-race operational large cover mutate fuzz bench compare stress stress-build ectread tla vuln gate vet crossvet fmt check check-norace skips clean

all: build

$(TMPDIR):
	@mkdir -p $(TMPDIR)

build: | $(TMPDIR)
	$(GO) build $(BUILDFLAGS) -o $(BIN) ./src/cmd/eictar

# The release binaries: one directory for each platform that the CI workflow
# tests (doc/design.eml 15.1), with the man page, the bash completion, the
# README and the license. Windows gets eictar.exe, and no man page or bash
# completion.
# The release workflow packs each directory and writes the checksums.
#   make release VERSION=1.0.0
RELEASE_TARGETS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 \
                   freebsd/amd64 freebsd/arm64 netbsd/amd64 netbsd/arm64 \
                   openbsd/amd64 openbsd/arm64 windows/amd64 windows/arm64
release: | $(TMPDIR)
	rm -rf .build/release
	@for t in $(RELEASE_TARGETS); do \
		os=$${t%/*}; arch=$${t#*/}; dir=.build/release/eictar-$(VERSION)-$$os-$$arch; \
		exe=eictar; unix="doc/eictar.1 completions/eictar.bash"; \
		if [ $$os = windows ]; then exe=eictar.exe; unix=; fi; \
		echo "$$os/$$arch"; \
		mkdir -p $$dir && \
		GOOS=$$os GOARCH=$$arch CGO_ENABLED=0 $(GO) build $(BUILDFLAGS) -o $$dir/$$exe ./src/cmd/eictar && \
		cp $$unix README.md LICENSE TRADEMARKS.md THIRD_PARTY.md $$dir/ || exit 1; \
	done

test: | $(TMPDIR)
	$(TESTENV) $(GO) test -p $(TESTP) -timeout $(TESTTIMEOUT) $(PKGS) ./tools/...

test-race: | $(TMPDIR)
	$(TESTENV) $(GO) test -race -p $(TESTP) -timeout $(TESTTIMEOUT) $(PKGS) ./tools/...

# Drives the compiled binary end to end; see doc/testing.md 2.
operational: | $(TMPDIR)
	$(TESTENV) $(GO) test -tags operational ./src/operational/

# An archive larger than 4 GiB through each operation (doc/testing.md 2).
# LARGE is the size of its large file in GiB. The test needs approximately
# four times that much free space in .tmp/.
LARGE ?= 4
large: | $(TMPDIR)
	EICTAR_TEST_LARGE=$(LARGE) $(GO) test -count=1 -tags operational -run TestLargeArchive -timeout 2h -v ./src/operational/

# The coverage of the unit tests and the operational tests together
# (doc/testing.md 5). The operational tests run a binary that is built with
# coverage, and each run writes its counts into GOCOVERDIR. The report is in
# .tmp/cover: cover.txt for each function, and cover.html.
COVERDIR := $(CURDIR)/.tmp/cover
COVERPKG  = $(shell $(GO) list ./src/... | grep -v /testutil | paste -sd, -)

cover: | $(TMPDIR)
	rm -rf $(COVERDIR)
	mkdir -p $(COVERDIR)/unit $(COVERDIR)/operational
	$(TESTENV) $(GO) test -p $(TESTP) -count=1 -cover -coverpkg=$(COVERPKG) $(PKGS) -args -test.gocoverdir=$(COVERDIR)/unit
	GOCOVERDIR=$(COVERDIR)/operational $(TESTENV) $(GO) test -count=1 -tags operational ./src/operational/
	$(GO) tool covdata textfmt -i=$(COVERDIR)/unit,$(COVERDIR)/operational -pkg=$(COVERPKG) -o $(COVERDIR)/cover.out
	$(GO) tool cover -func=$(COVERDIR)/cover.out > $(COVERDIR)/cover.txt
	$(GO) tool cover -html=$(COVERDIR)/cover.out -o $(COVERDIR)/cover.html
	@echo "=== unit tests alone"
	@$(GO) tool covdata percent -i=$(COVERDIR)/unit -pkg=$(COVERPKG)
	@echo "=== unit and operational tests"
	@$(GO) tool covdata percent -i=$(COVERDIR)/unit,$(COVERDIR)/operational -pkg=$(COVERPKG)
	@tail -1 $(COVERDIR)/cover.txt

# Mutation testing (doc/testing.md 5): one small change at a time to the
# code of each package in MUTATE, and its tests. A change that no test finds
# is a survivor. MUTATE_FLAGS passes options, for example:
#   make mutate MUTATE=./src/internal/archive MUTATE_FLAGS="-files '^dict' -j 8"
# The operational tests count for cli: they build the binary with the mutant.
#   make mutate MUTATE=./src/internal/cli \
#     MUTATE_FLAGS="-tags operational -test ./src/internal/cli,./src/operational"
# go run ./tools/mutate -h lists the options. A survivor in MUTATE_ACCEPTED,
# the list of mutants that no test can find, does not count, and each entry
# gives its reason.
MUTATE          ?= ./src/internal/format ./src/internal/crypt ./src/internal/pipeline
MUTATE_FLAGS    ?=
MUTATE_ACCEPTED ?= tools/mutate/accepted.txt

mutate: | $(TMPDIR)
	$(GO) run ./tools/mutate -accepted $(MUTATE_ACCEPTED) $(MUTATE_FLAGS) $(MUTATE)

# Each fuzz target, as package:name (doc/testing.md 5, step 4).
FUZZ_TARGETS := format:FuzzHeaderUnmarshal format:FuzzTrailerUnmarshal \
	format:FuzzDecodeIndex format:FuzzUnmarshalCryptoHeader \
	codec:FuzzDecoders codec:FuzzZstdDictionary \
	crypt:FuzzChunkOpen crypt:FuzzIndexAndDictOpen \
	archive:FuzzArchive fsutil:FuzzMatch \
	cli:FuzzCompressSpec cli:FuzzConfigFile

fuzz: | $(TMPDIR)
	@for pt in $(FUZZ_TARGETS); do \
		p=$${pt%%:*}; t=$${pt#*:}; \
		echo "=== $$t"; \
		GOMEMLIMIT=$(FUZZMEMLIMIT) $(GO) test ./src/internal/$$p/ -run=XXX -fuzz="^$$t\$$" -fuzztime=$(FUZZTIME) $(if $(FUZZPARALLEL),-parallel=$(FUZZPARALLEL)) || exit 1; \
	done

# Go benchmarks of eictar alone: create and extract throughput per codec.
bench: | $(TMPDIR)
	$(GO) test ./src/internal/archive/ -run=XXX -bench=. -benchtime=3x

# eictar against tar piped into zstd, xz and gzip, on DIR (default: the module
# cache). Needs tar, zstd, xz and gzip on PATH. See bench/compare.sh.
compare: build
	bench/compare.sh $(DIR)

# List the tests that this platform skips, with their reasons, and the tests
# that fail, with their output. CI runs it after check, so that a green job
# also says what it did not test, and a red one says which test failed.
skips: | $(TMPDIR)
	@echo "=== unit tests"
	@$(TESTENV) $(GO) test -p $(TESTP) -count=1 -json ./src/... | $(GO) run ./tools/testskips
	@echo "=== operational tests"
	@$(TESTENV) $(GO) test -count=1 -json -tags operational ./src/operational/ | $(GO) run ./tools/testskips

# Random end-to-end testing against a model of the archive (doc/testing.md
# 4). STRESS passes options, for example:
#   make stress STRESS="-duration 30m"
#   make stress STRESS="-seed 1234 -sequences 1"
# make stress-build builds the tester alone, to run it as .build/stress
# (.build/stress -h lists its options).
STRESS_BIN := .build/stress

stress: build stress-build
	$(STRESS_BIN) -eictar $(BIN) $(STRESS)

stress-build: | $(TMPDIR)
	$(GO) build -trimpath -o $(STRESS_BIN) ./tools/stress
	$(GO) build -trimpath -tags faultinject -o .build/eictar-faults ./src/cmd/eictar

# The TLA+ models of the protocols (doc/testing.md 5, step 5), checked
# with TLC. Each entry is MODEL:CONFIG:RESULT. RESULT is ok, or the property
# that TLC must find broken, or deadlock: those configurations take out a
# guarantee of the program, to show that the model finds the fault.
JAVA       ?= /opt/java/bin/java
TLA_JAR    ?= tla2tools.jar
TLA_CHECKS := Commit:Commit:ok \
	Commit:Commit_NoSyncBeforeTrailer:OldOrNew \
	Commit:Commit_NoSyncAfterTrailer:SuccessIsDurable \
	Commit:Commit_NoSyncAfterTruncate:ErrorLeavesTheOld \
	Replace:Replace:ok \
	Replace:Replace_NoSyncBeforeRename:OldOrNew \
	Replace:Replace_NoSyncDir:SuccessIsDurable \
	Writers:Writers:ok \
	Writers:Writers_CreateReplaces:NoLostAppend \
	Writers:Writers_NoCheckPath:NoLostAppend \
	Writers:Writers_ReadBeforeLock:NoLostAppend \
	Budget:Budget:ok \
	Budget:Budget_OneWorker:ok \
	Budget:Budget_Wide:ok \
	Budget:Budget_NoSpillBeforeWait:deadlock \
	Budget:Budget_SpoolWaits:deadlock \
	Budget:Budget_OneChunk:deadlock

tla: | $(TMPDIR)
	@for c in $(TLA_CHECKS); do \
		model=$${c%%:*}; rest=$${c#*:}; cfg=$${rest%%:*}; want=$${rest#*:}; \
		out=$$($(JAVA) -Djava.io.tmpdir=$(TMPDIR)/tla -XX:+UseParallelGC -cp $(TLA_JAR) \
			tlc2.TLC -noGenerateSpecTE -metadir $(TMPDIR)/tla/$$cfg -workers auto \
			-config spec/$$cfg.cfg spec/$$model.tla 2>&1); \
		if [ "$$want" = ok ]; then \
			echo "$$out" | grep -q "No error has been found" || { echo "$$out"; echo "FAIL $$cfg"; exit 1; }; \
			echo "ok    $$cfg: $$(echo "$$out" | grep -o '[0-9,]* distinct states found' | tail -1)"; \
		else \
			if [ "$$want" = deadlock ]; then pat="Deadlock reached"; msg="a deadlock"; \
			else pat="Invariant $$want is violated"; msg="$$want broken"; fi; \
			echo "$$out" | grep -q "$$pat" || { echo "$$out"; echo "FAIL $$cfg: TLC did not find $$msg"; exit 1; }; \
			echo "ok    $$cfg: TLC finds $$msg, as it must"; \
		fi; \
	done

# The second reader, written from doc/format.md alone (doc/testing.md 5,
# step 2). .build/ectread -h lists its options.
ectread: | $(TMPDIR)
	$(GO) build -trimpath -o .build/ectread ./tools/ectread

# The known vulnerabilities of the modules and of the standard library that
# the code of eictar calls. The scan uses the toolchain of GO, so it finds a
# fault of the standard library that a newer patch release fixes. It needs
# the network, for the module and for the database at vuln.go.dev.
GOVULNCHECK ?= golang.org/x/vuln/cmd/govulncheck@v1.8.0

vuln: | $(TMPDIR)
	$(GO) run $(GOVULNCHECK) ./src/...

# The release gate (doc/testing.md 5, step 6): every step below, on a
# worktree of the commit GATE_REF, with a record in .build/gate/. With the
# defaults it takes about a day. Try it with less, for example:
#   make gate GATE_STEPS="check vuln"
#   make gate GATE_FUZZTIME=1m GATE_STRESSTIME=5m
# tools/gate/gate.sh tells what each setting does.
GATE_REF        ?= HEAD
GATE_STEPS      ?= check tla vuln mutate fuzz stress
GATE_FUZZTIME   ?= 1h
GATE_STRESSTIME ?= 8h
GATE_MUTATE     ?= format crypt pipeline codec fsutil meta interrupt archive cli

gate:
	GO="$(GO)" GATE_REF="$(GATE_REF)" GATE_STEPS="$(GATE_STEPS)" \
	GATE_FUZZTIME="$(GATE_FUZZTIME)" GATE_STRESSTIME="$(GATE_STRESSTIME)" \
	GATE_MUTATE="$(GATE_MUTATE)" GOVULNCHECK="$(GOVULNCHECK)" JAVA="$(JAVA)" TLA_JAR="$(TLA_JAR)" \
	tools/gate/gate.sh

vet: | $(TMPDIR)
	$(GO) vet $(PKGS) ./tools/...
	$(GO) vet -tags operational ./src/operational/
	$(GO) vet -tags faultinject ./src/internal/archive/

# vet for each platform of CI (doc/design.eml 15.1), from this machine. A
# file for one platform can use a name that another platform does not have,
# and only a build for that platform shows it.
CROSS_GOOS := linux darwin freebsd netbsd openbsd windows

crossvet: | $(TMPDIR)
	@set -e; for os in $(CROSS_GOOS); do \
		echo "vet GOOS=$$os"; \
		GOOS=$$os $(GO) vet $(PKGS) ./tools/...; \
		GOOS=$$os $(GO) vet -tags operational ./src/operational/; \
	done

fmt: | $(TMPDIR)
	$(GO) fmt $(PKGS) ./tools/...

# CI builds and tests on each platform itself, so it leaves crossvet out:
# make check CROSSVET=
CROSSVET ?= crossvet

check: fmt vet $(CROSSVET) test-race operational

# check without the race detector, for platforms that do not have it
# (NetBSD, OpenBSD).
check-norace: fmt vet $(CROSSVET) test operational

clean:
	rm -rf .build .tmp
