# eictar — History

Date: 2026-10-15
Applies to: v1 (format version 1.0)

This document gives the milestones that built eictar, and the changes of
each release. `design.eml` describes the format and the program, and
`testing.md` describes the tests. This document was §16 of `design.eml`
until 2026-10-15.

## Contents

[1. Milestones](#1-milestones) ·
[2. Releases](#2-releases)

## 1. Milestones

Each milestone includes its unit tests (testing.md §1). From M2, each milestone also
extends the operational tests (testing.md §2). "Complete" means that the tests exist
and pass, not that the feature ran once by hand.

1. **M1 — Skeleton** *(complete)*: the module and the option parser. The
   `format` package, with the header, the trailer, the index and their fuzz
   tests. The `testutil` fixtures and the tree comparison. An operation that
   is not built yet exits with 70 and names its milestone. Every operation is
   built now, and the rule stays for an option that is not (design.eml §10.6).
2. **M2 — Plaintext core** *(complete)*: create, list, extract and
   `--list-codecs`, with the codecs `none` and `zstd`. It supports regular
   files, directories and **symbolic links**. Links, `-h` and the `os.Root`
   protection came early from M5. The program refuses a type that it cannot
   store (a device, a socket, a named pipe). It never skips such a file
   without a message. `--keep-going` changes the refusal to a warning and
   exit 1.
3. **M3 — Concurrency** *(complete)*: `src/internal/pipeline` (the chunk pool,
   the spools, the memory budget with `TryAcquire`), parallel extraction,
   `-j`, `--memory-limit` and `--spill-threshold`. Tests with 1 to 64 workers
   pass under `-race`. The measured speedup is 5.5 times on eight cores
   (design.eml §8.2). The first version deadlocked (design.eml §8.1). Its
   workers also shared an encoder with one state, so `-j 8` was no faster
   than `-j 1` (design.eml §8.2).
4. **M4 — Encryption** *(complete, reviewed)*: `src/internal/crypt` holds
   Argon2id, the HKDF key schedule, XChaCha20-Poly1305 for chunks, and the
   sealed and authenticated index. The milestone also added `--encrypt`,
   `--encrypt-index`, the passphrase sources, the KDF limits and the memory
   check of design.eml §A.3. Fixed vectors test the key schedule. Tamper tests cover
   content, metadata, truncation, chunk movement and downgrade.
5. **M5 — Metadata** *(complete)*: `src/internal/meta`. Xattrs and ACLs,
   hardlinks, pipes, devices, holes, ownership by name and number, special
   mode bits with `-p`, and link times with `utimensat`. Also `--exclude`,
   `-X`, `--one-file-system`, and a long listing with owner and codec. A 4 GB
   disk image with two small data regions archives to 472 bytes and extracts
   with its holes. Symbolic links came early, in M2.
6. **M6 — Mutation** *(complete)*: append, update, delete, compact,
   `--verify`, `--info` and `--repair`, with `--on-conflict`, `--update-mode`
   and `--quick`. The milestone also added the crash-consistency tests and
   the golden files. The review changed the index nonce from the generation
   to a random value (design.eml §6.3). It also corrected three faults:
   - a replace under `--keep-going` lost both copies of a path that failed
   - a hardlink pointed to a member that failed
   - `-u` stored the second name of a hardlink pair again in full

   A second code review corrected two more faults, each with a regression
   test:
   - a read error part way through a file crashed the program, because a
     worker wrote a chunk to a spool that was already closed
   - a failed create removed the archive that was already at the path (design.eml §9)

   The review also changed the write sequence. The design put the new blobs
   on top of the old trailer, so a crash left nothing to recover. Now they
   go after it (design.eml §9.1).

   The same review made each pattern of `-t`, `-x` and `--verify` match at
   least one member, as for `--delete` (exit 2). It also made the other
   links to a target that was not extracted link to the first copy (design.eml §7.7). It
   removed dead code, and one copy of each chunk. design.eml §15.2 lists the items that
   it left for later.
7. **M7 — Completion** *(complete)*: the configuration file and the
   environment variables (design.eml §11), and the codecs gzip, flate, xz and s2
   (design.eml §10.2). Also `--progress` (design.eml §10.10), `--recompress` (design.eml §9.3), and the
   advisory lock for writers (design.eml §9.6). Also the man page (`doc/eictar.1`), the
   format reference (`doc/format.md`), and the benchmarks (design.eml §8.4). Every
   option is built. The `Makefile` sets `GOCACHE`, so a build writes nothing
   outside the project (design.eml §12).

   The work changed three points of the M6 design. The M6 design locked the
   new file of compact. Now a writer locks the archive, and then makes sure
   that the path still names the file that it locked (design.eml §9.6). There is no bzip2 codec for
   decompression only (design.eml §10.2). `--no-config` ignores the `EICTAR_*`
   variables too, not only the file (design.eml §11).

   The work found and corrected these faults:
   - the xz reader took its dictionary size from the stream, so a crafted
     chunk was able to make it allocate 4 GiB (design.eml §10.2)
   - the binary tree of the xz library takes hours on a chunk of zeroes
   - a lock on a file that a rename replaced let an append write to the old,
     unlinked file (design.eml §9.6)
   - a variable named `EICTAR_*` for `--passphrase-env` was refused as an
     unknown setting (design.eml §11.2)
   - each file took a new 4 MiB read buffer, and create was up to 7 times
     slower than necessary (design.eml §8.4)
   - a gzip chunk carried a meaningless time
8. **M8 — Other UNIX-like platforms** *(complete)*: metadata on macOS,
   FreeBSD, NetBSD and OpenBSD, as design.eml §15.1 describes. Open questions 4 and 5
   are decided (design.eml §1.1, rows 8 and 9). The CI workflow in
   `.github/workflows/ci.yml` passes on all five platforms. The first runs
   found five faults that no run on Linux had shown:
   - a deadlock in the pipeline, on a CI runner with two CPUs (design.eml §8.1)
   - `.tmp` is not in the repository, and `vet` and `fmt` did not create it
   - a configuration test used a worker count that is the default on a CI
     runner with two CPUs
   - the hole test expected the 4 KiB granularity of ext4, but ZFS reports
     128 KiB records
   - a recompress test expected holes on NetBSD and OpenBSD, which store
     files dense. Also, the NetBSD job used `sort -V`, which NetBSD does not
     have.
9. **M9 — Format revision** *(complete)*: a random data key that the
   passphrase wraps, `--change-passphrase` (design.eml §9.7), and a keyed member digest
   in encrypted archives (design.eml §6.2). Both change the format, so they come before a
   first release, with new test vectors and golden files. Before M9, the
   passphrase gave the master key directly, so a change of passphrase was not
   possible, and the header held the `check` value of M4 to find a wrong
   passphrase. The tag of the wrapped key took its place (design.eml §6.2). The
   member digest was not keyed, so it showed if the archive held a file that
   an observer had (design.eml §14.1). These are two of the items that the M6
   review left for later (design.eml §15.2).
10. **M10 — Dictionaries** *(complete)*: `-Z zstd:train` trains a zstd
    dictionary in a pass before the compression. The archive stores it,
    sealed when the archive is encrypted (design.eml §4.2, §5.1, §6.3). Codec
    keys take the form `k[=v]`, so `long` and `train` can stand alone
    (design.eml §10.2). The dictionary adds index fields, so it comes before the first
    release, v1.0.0, with a new golden archive.
11. **M11 — Identical content** *(complete)*: a member whose content is
    already in the archive refers to the blob of that member, and stores
    nothing (design.eml §4.3). A file with the size of a stored one is hashed before
    it is compressed. `--no-dedup` turns the rule off. It adds the member
    field `data`, so it comes before v1.0.0, with a new golden archive.

## 2. Releases

Between M9 and M10, the module path became `github.com/philmalin/eictar`.
The interface also got the `.ect` extension (design.eml §10.12), and selection by
regular expression, `-R` and `--exclude-regex` (design.eml §10.11). After M11, the
release workflow made the first release, v1.0.0 (design.eml §12.3). The next release,
v1.0.1, made zstd level 12 the default (design.eml §10.2), in place of 3, the
default of zstd. It also bounded the memory of the encoders, because the test
machines of FreeBSD and OpenBSD ran out of memory at level 12 (design.eml
§8.2).

**v1.0.2 is a security release.** A review of v1.0.1 found eight problems
(`doc/Security_Audit.eml`). Two were serious for a root user with an archive
from someone else: privileged xattrs, and a member `.`. The release fixes six,
each with a test (design.eml §7.7, §9, §14), and documents the other two (design.eml §14.1).

**v1.0.3** makes `--verify` parallel (design.eml §9.4), and uses decoders again,
within a bound that a hostile index cannot raise (design.eml §8.3; finding 10 of the
audit). The default of `-j` is three quarters of the CPUs (design.eml §8). A name that
is an existing directory gets `.ect` even when it has a dot (design.eml §10.12). A new
fuzz target covers a zstd dictionary from an archive.

**v1.0.4** comes from a review of the code after v1.0.3, and fixes these
faults:

- **Compact can lose an append.** Compact read the index before it took the
  lock. An append that committed between the two was not in the compacted
  archive, which replaced the file. Compact now takes the lock first, as
  design.eml §9.6 requires.
- **`--keep-going` does not cover the walk.** A directory that could not be
  read, or a file that went away during the walk, stopped a create or an
  append with no archive. Under `--keep-going` it is now a failed member:
  the directory is archived empty (left out on macOS, which cannot read its
  extended attributes), and the run ends with exit 1 (design.eml §10.4).
- **`--keep-going` does not cover the final pass of extraction.** The first
  directory whose metadata failed stopped the run, and the directories after
  it kept their private mode of 0700. The pass now goes on (design.eml §8.3).

It also makes extraction of small files about 3 times faster, with a root
for each directory and batches of files, and it copies the list of members
less often (design.eml §8.3). Parallel `--verify` no longer copies every member. A
reader now refuses a flag or a reserved byte that it does not know, as a
newer version of the format (design.eml §3.1). Thus a later version can mark a change
that this one must not ignore. The format is still 1.0: v1.0.4 reads every
earlier archive, and earlier versions read what it writes.

The tag of v1.0.3 left out the tests of its pool of decoders and the
results of its fuzz run (`doc/Security_Audit.eml` §6). v1.0.4 has them.

**v1.0.5** updates `klauspost/compress` to v1.20.1, `ulikunitz/xz` to
v0.5.17 and `klauspost/cpuid` to v2.4.0. The updates change decoders that
read untrusted archives: the zstd and huff0 decoders, and an xz reader that
returns no data and no error is no longer a failure. `make check` and a fuzz run of each target passed,
the ratios did not change, and the speed did not change by more than the
noise of the benchmarks (design.eml §12.3). The program now warns when an xz preset
has a dictionary larger than the chunk size, as it does for a zstd window
(design.eml §10.2). `THIRD_PARTY.md` lists the modules in the binary with their license
texts, and a release includes it. Dependabot proposes updates of the modules
and the actions each month (design.eml §12.3).

**v1.0.6 is a security release**, and it adds two operations. A review of
the changes after v1.0.5 found two problems (`doc/Security_Audit.eml` §7).
The release fixes both, each with a test:

- **The walk can leave the tree** (finding 11, medium). The walk examined a
  directory with `lstat`, and then opened it by its path. A user who can
  write in the tree can replace the directory with a link between the two
  steps. A root backup of that tree then stores files from outside it. The
  walk now holds each directory that it enters open, opens each entry
  through it, and makes sure that a directory it opens is the one that
  `lstat` found (design.eml §14.5). The cost is about 30 ms on 20000 files, for
  `--diff` only (design.eml §9.8).
- **A name can control the terminal** (finding 12, low). The program wrote
  member names to the terminal as they are. A crafted name can move the
  cursor, change the title, or hide text. On a terminal, the program now
  escapes control characters, invalid UTF-8, bidirectional controls and the
  backslash in a name. A message is always escaped (design.eml §10.13). A listing that
  goes to a file or a pipe does not change.

The new operations:

- `--diff` compares an archive with the tree on disk (design.eml §9.8). It reports the
  members that are not on disk, the paths on disk that are not in the
  archive, and each difference of type, content or metadata. It changes
  nothing, and it ends with exit 1 when there is a difference.
- `-n` (`--dry-run`) shows the paths that create, append, update, extract or
  delete would write or delete, with the same selection, and changes
  nothing (design.eml §9.9). Use it to see what a pattern or a regular expression
  takes.

Other changes:

- `zstd:train` alone is now `train=auto`. The writer measures the best size
  of the dictionary on the files, and uses no dictionary when none helps
  (design.eml §4.2). Before, `train` used a fixed 112 KiB, which made 9 of 29 test
  trees larger than no dictionary. `train=SIZE` still gives a fixed size.
- On a read, an `--exclude` glob with a `/` now takes the contents of a
  directory that it matches, as the walk does (design.eml §10.11). Before, it took
  only the directory.
- `--diff` keeps the differences of a path whose extended attributes it
  cannot read. macOS refuses them for a file that the user cannot read
  (design.eml §9.8).
- `-h` on an operation that does not walk is a usage error. Before, the
  program ignored it.

The format is still 1.0. v1.0.6 reads every earlier archive, and earlier
versions read what it writes. An archive made with `train=auto` holds an
ordinary dictionary, so v1.0.5 reads it too.

**v1.0.7 adds one option, and fixes two faults.**

The new option:

- `--strip-components N`, with `-x` and `--diff`, removes the first N
  components of each path (design.eml §10.14). Patterns, `-R` and `--exclude` match
  the paths in the archive, before the strip. A member with N components
  or fewer is not extracted. When two members get one path, the later one
  in path order is extracted, with a warning, and the run ends with exit 1.
  Two directories with one path are not a collision. A path that is not
  safe is not stripped, so the extraction still refuses it. `--diff` with
  the option compares the tree that such an extraction writes. The option
  is refused with `-O`, and in a configuration file.

The fixes:

- `--diff` reported the directory of a member as a path that the archive
  lacks, when `-r a/b/c` had added the member by its own path, with no
  member for `a/b` (design.eml §9.8).
- An encrypted archive whose crypto header gives less than 8 KiB of KDF
  memory for each thread now gives exit 3, for damage. Before, it gave
  exit 4, as for an internal error (design.eml §6.2). The program refused the archive
  in both versions, and read no data from it.

Other changes:

- The stress tester has steps for `--diff`, `-n` and `--strip-components`.
  Its summary starts with PASS or FAIL, and gives each check with the
  number of times that it held, and the five slowest commands (testing.md §4).
  Runs of 1, 2 and 3 hours found the second fix above, and the cost that
  design.eml §15.2 records.
- design.eml §15.2 records why `zstd:train` is slow at level 10 and above on small
  files or small chunks, and a fix in the library that a prototype
  measured. The item waits for the library.
- A test of `--diff` no longer depends on the resolution of the file
  times. It failed now and then on OpenBSD.

The format is still 1.0. v1.0.7 reads every earlier archive, and earlier
versions read what it writes.

**v1.0.8 fixes one fault, and starts the work for Windows.**

The fix:

- A create could hang with no message when a member could not move to disk.
  When memory is full, the reader moves the member that it reads to a spill
  file, and then waits for memory. If the spill file could not be made, for
  example on a full disk, the member kept its memory, and the wait did not
  end. Now the member fails with the error of the spill (design.eml §8).

Other changes:

- On Windows, the writer also removes the drive or the share from an
  absolute path. Thus the notice is now "removing leading '/', '..' or
  drive from member names" (design.eml §7.3). On other platforms, only the text of
  the notice changes.
- Windows is not a supported platform yet, and the release has no Windows
  binary. The program now passes the tests there, and the CI workflow runs
  them. design.eml §15.1 gives what the program does on Windows. The work found that
  the check against a file swapped in after the walk did nothing on Windows
  for a path named on the command line (`doc/Security_Audit.eml`, finding 3).
  That fault was on Windows only.
- `make large` takes an archive past 4 GiB through each operation that reads
  or writes an offset or a length (testing.md §2).
- The stress tester checks the identity of hardlinks after each extraction.
  It gives a new entry another name when its name is taken. A 4-hour run
  failed on such a collision, and an 8-hour run passed after the fix
  (testing.md §4).
- `make crossvet` runs `vet` for each platform from one machine, and `make
  check` includes it. CI leaves it out, and uses the caches that `setup-go`
  saves (design.eml §12, §15.1).

The format is still 1.0. v1.0.8 reads every earlier archive, and earlier
versions read what it writes.

**v1.1.0 makes Windows a supported platform, and fixes one fault on
OpenBSD.**

Windows:

- Windows is now a supported platform, on amd64 and arm64. The release has a
  `.zip` file with `eictar.exe` for each. It has no man page. The CI job for
  Windows now fails the workflow when a test fails (design.eml §12, §15.1).
- On Windows, eictar records no owner, no mode and no extended attributes.
  It skips named pipes and device nodes on extraction, with a notice. It
  stores a file with holes dense. design.eml §15.1 gives the other differences.
- The program reads the owner and the ACL of a configuration file and a
  passphrase file. It refuses a configuration file that an account other
  than you, SYSTEM or the Administrators group owns, or that the ACL lets
  such an account write. It warns about a passphrase file that such an
  account owns or can read (design.eml §11, §15.1, `doc/Security_Audit.eml`,
  finding 8). Before, the program did not do these checks on Windows.
- `GlobalMemoryStatusEx` gives the size of the RAM for the budget and for
  the check of the key derivation (design.eml §8.1, §15.1).

The fix:

- On OpenBSD, the program did not get the size of the RAM. It asked for
  `hw.physmem64`, which `x/sys` does not know on OpenBSD. Thus the budget
  did not use a quarter of the RAM as its limit, and the check of the key
  derivation did nothing. Thus on a small machine, a key derivation that
  asked for more memory than the machine had got no refusal, and the kernel
  stopped the process with no message. The program now asks for `hw.physmem`, which `x/sys` maps to
  `HW_PHYSMEM64` (design.eml §15.1). `TestTotalMemory` checks that each supported
  platform gives a size.

The format is still 1.0. v1.1.0 reads every earlier archive, and earlier
versions read what it writes.

**v1.1.1 fixes faults that a new plan of tests found (testing.md §5).** The plan
measures how strong the tests are, and makes the disk fail under each
operation. Each fix has a test that fails without it.

The fixes that change what an archive holds, or the result of a command:

- With `--one-file-system`, a `stat` that failed gave the device 0. Each
  directory was then on another file system, and the archive was empty,
  with no error. Now a failure stops the create.
- `--diff` did not check a hardlink whose target did not `lstat`, for any
  error, and found no difference. Now only a target that is gone is not
  checked, and the walk reports it as missing. The other errors are
  failures.
- Before a link, a pipe or a hardlink replaced a node on extraction, a
  failed `lstat` counted as "nothing there". Now it is an error.
- On NetBSD, each device node that `--preserve-devices` made was 0:0. A
  fault in `x/sys` put the device number where NetBSD has a padding
  argument. eictar now makes the system call itself (design.eml §15.1).
- `--compact --recompress` could stop with a panic when the compression
  failed: the read of the old archive went on after the archive was
  closed. Now the operation waits for that read to stop.
- The writer did a `stat` of the archive for each file of the walk, and a
  failure gave "not the same file". An archive inside a path to archive
  could then go into itself. Now the writer does one `stat` when the
  archive opens, and a failure stops the run.

The fixes of messages and of exit codes:

- `--repair` ignored the error of its last `close`, which can report a
  lost write on NFS. Now it is an error.
- A read that failed while `--repair` loaded a generation counted as
  damage, and repair said that the archive had no complete generation
  (exit 3). Now it is an I/O error (exit 4).
- Each error that opened a directory of the walk said "changed after the
  walk found it". Now a fault of the disk shows as itself.
- A requested path whose parent did not open was walked by its path, for
  any error. Now only a permission error does that.
- The progress meter of `--compact --recompress` counted the content of
  the members that share it, which a recompress does not decode, so it
  never reached its total.
- On Windows, the check for a link that another user planted in the path
  of `-f` stopped at the volume, and checked nothing
  (`doc/Security_Audit.eml`, finding 4).

Faults that no release showed, now fixed too:

- When an encoder failed on a chunk that was not the last to return, the
  member was left out with no error. No codec of eictar fails that way.
- After a create failed, a member could still be emitted. The run gave the
  error all the same, so no archive was wrong.

The format:

- The writer, compact and recompress do not write `off` on a member with
  no blob, as `doc/format.md` §8.3 says. A reader accepts it and ignores
  it, because 1.1.0 and earlier wrote it.
- The validator refuses more shapes of a hostile index: a chunk on a
  member that is not a file, and a chunk for an empty payload. No version
  of eictar wrote them.
- `doc/format.md` is now the specification of the format, and the tests
  check the key schedule against it.

The format is still 1.0. v1.1.1 reads every earlier archive, and earlier
versions read what it writes.

**v1.1.2 is a security release.** It is the first release that passed the
release gate (testing.md §5, step 6). The gate ran each check of the plan
on the code of the release, in 24 hours: 1 hour of fuzzing for each
target, and 8 hours of stress.

The security fix:

- `klauspost/compress` goes from v1.20.1 to v1.20.2, which fixes
  GHSA-fpmh-frq8-7rj8. A crafted zstd chunk made the decoder panic, so
  eictar stopped with a crash in place of exit 3. Two crafted chunks are
  enough, because the bad state stays in the library for the next chunk.
  A test decodes the input of the advisory, in eictar and in the second
  reader.

The other fixes:

- A create of an archive that did not exist could rename over one that a
  second create made in the meantime, and lose an append to it that had
  reported success. Now that create stops with exit 4 (design.eml §9.6).
- The passphrase prompt read for ever, at the full speed of a CPU, when the
  terminal closed while it waited. The prompt used `term.ReadPassword`,
  which reads again after a read of 0 bytes. On Unix, the program now reads
  the line itself, and the end of the input stops it with exit 4
  (design.eml §10.3). A CI run found it: `TestPromptReadFails` waited for 30
  minutes.
- The reader matched a CBOR map key to a field of another case: it read
  `salT` as `salt` in the crypto header, and `Path` as `path` in the index.
  Now a key is a field only when its bytes are equal, as
  `doc/format.md` §8.1 says. No writer of eictar made such a key, so each
  archive of eictar reads as before.

The format:

- After a compact of an archive whose members were all deleted, the index
  held `members` as null. `doc/format.md` §8.2 asks for an array, and the
  writer now writes an empty array. Each version reads both forms.
- `doc/format.md` §6 gives the bound on the window of a zstd frame that
  eictar applied without a statement: `max(1 MiB, chunk)`. The second
  reader applies it too. The bound does not change what eictar reads or
  writes.

The release:

- `make gate` runs every check of testing.md §5 on one commit, and
  `make vuln` scans for known vulnerabilities. The release workflow runs
  `make vuln` too.
- A release needs Go 1.27.2 or later, which fixes GO-2026-6604 in
  `os.Root` on Windows. The release workflow fetches the newest patch
  release of Go, and does not use an older one from the cache of the
  runner.

The format is still 1.0. v1.1.2 reads every earlier archive, and earlier
versions read what it writes.

**v1.1.3 makes zstd faster.** It passed the release gate (testing.md §5,
step 6) on c40b3ee: 1 hour of fuzzing for each target, and 8 hours of
stress. The commits after c40b3ee change only documents and
`build-fork.sh`, which is not part of the program.

The changes:

- `klauspost/compress` goes from v1.20.2 to v1.20.3. On one core, zstd
  decodes 40% faster on source code, and 17% faster on binary data. Level
  3 encodes 10% to 14% faster. The other levels, gzip and s2 have the same
  speed. zstd output is up to 0.4% smaller, and the gzip and s2 output
  does not change. The slow dictionary at level 10 and above stays
  (design.eml §15.2).
- `BenchmarkCodecs` measures each codec without the file system
  (design.eml §8.4). `bench/compare.sh` ran eictar with the configuration file of the
  user, so a setting there changed the codec of a row. It now runs eictar
  with `--no-config`, and its `zstd:level=3` rows give the level.
- design.eml §15.2 has new measurements of the slow dictionary at level 12,
  and of a fix in a fork of the library. With the fork, `zstd:train` on
  20000 JSON files takes 3.3 s, against 23.8 s. `build-fork.sh` makes a
  local build with the fork. A release keeps the library in go.mod.

The tests:

- The mutation step of the gate on 36b4475 found a change in
  `Spool.spill` that no test detected. `TestPipelineFaults` made the write
  of the buffer fail only in some orders of its workers.
  `TestSpillWriteFails` now makes this write fail every time. It requires
  the error from the `Write` that spilled, and requires that the spill file
  is closed.

The format is still 1.0. v1.1.3 reads every earlier archive, and earlier
versions read what it writes.

**v1.1.4 adds `--diff-extract` and `--encrypt-archive`, and fixes faults
that the release gate and a review of the code found.** It passed the
release gate (testing.md §5, step 6) on 5bfee24: 1 hour of fuzzing for
each target, and 8 hours of stress. The commits after 5bfee24 change only
documents.

The changes:

- `completions/eictar.bash` gives tab completion in bash (design.eml §10.8).
  It completes the options, the codecs and the other fixed values, and file
  names. Each release archive for a Unix system holds it, next to the man
  page. Two tests keep it in step with the parser.
- `--diff-extract` is for the time before you remove the source of an
  archive (design.eml §9.10). It does all that `--diff` does. It also
  extracts each member, with the code of `-x`, into a scratch directory,
  compares the copy with the file byte by byte and by its metadata, and
  removes it. Thus it finds a fault of the digest code, or of extraction,
  that `--verify` and `--diff` cannot find. `--scratch-dir` chooses where
  the scratch directory goes. Times are compared to the precision of its
  file system. The stress tester runs it in half of its `--diff` steps.
- The modules from Dependabot: `fxamacker/cbor` goes from v2.9.4 to
  v2.9.6, `x/crypto` from v0.57.0 to v0.58.0, `x/sys` from v0.48.0 to
  v0.49.0, and `x/term` from v0.46.0 to v0.47.0. v2.9.5 of cbor was
  retracted. The changes of the cbor decoder are for tags, nulls and
  simple values, and for the storage of map entries. They do not change
  the result for an index that eictar accepts. The changes of `x/crypto` add assembly for
  loong64 only. In `x/sys`, `Listxattr` on FreeBSD and NetBSD now returns
  its error. Before, it gave an empty list. eictar calls `ExtattrList*`,
  not `Listxattr`, so this fault did not have an effect on eictar.
- `klauspost/compress` goes from v1.20.3 to v1.20.5. The main reason is a
  fault of the zstd encoder. Sometimes a block stored its literals raw
  after it made a new Huffman table for them. The next block could then
  use that table, which the decoder never got, so the decoder could not
  read that block. eictar does not decode a chunk after it compresses it.
  Thus only `--verify` or an extraction found such a chunk. In the decoder,
  `DecodeAll` no longer allocates the size that a crafted frame declares
  before it decodes anything. Also, a failed block no longer gives up to
  one block of old output before its error. flate and gzip get fixes to
  their decoders and their error reports, and zstd decodes faster without
  assembly. The output of the zstd and flate encoders changes, and
  archives stay readable in both directions. The slow dictionary at level
  10 and above, and the trainer that is not deterministic, stay
  (design.eml §4.2, §15.2).
- The modules from Dependabot: `fxamacker/cbor` goes from v2.9.6 to
  v2.10.0, `spf13/pflag` from v1.0.10 to v1.1.0, `x/crypto` from v0.58.0
  to v0.59.0, `x/sys` from v0.49.0 to v0.50.0, and `x/term` from v0.47.0
  to v0.48.0. The cbor encoder is faster, and its output for the index
  does not change. Map keys stay in bytewise order. The cbor decoder gets
  a relaxed mode, but only its stream decoder uses it, and eictar does
  not. The pflag changes are for unknown flags, custom bool flags and its
  usage text. eictar uses none of these, and prints its own usage. The
  changes of `x/crypto` are for ssh, openpgp and blake2s, which eictar
  does not use. In `x/sys`, the Windows system calls use a newer internal
  form. Its other fixes are in code that eictar does not call. `x/term`
  changes only its go.mod.
- `--encrypt-archive` encrypts an archive that was made without `-e`
  (design.eml §9.11). It is one operation, and needs no `-e`. Each member
  keeps its metadata and its compressed content. Each chunk and each
  dictionary is sealed under new keys, and each digest gets its keyed
  value. One decode checks each old digest first, so a damaged archive does
  not change. `--encrypt-index` and the `--kdf-*` options work as for
  create. An encrypted archive gives exit 2. Copies of the old unencrypted
  contents can remain on the disk, so each run prints a reminder, also with
  `-q`. The stress tester found a fault before the release: the decode used
  the positions of a catalog that had shrunk.
  `TestEncryptArchiveOfACatalogThatShrinks` covers it.
- `--info` gives the stored size of the content as a percentage of its
  size: `stored in 35871 bytes (32.5%)`.
- A chunk with bytes after the end of its compressed stream is now
  refused (format.md §6). A chunk is one stream. Before, eictar read the
  stream to its end and did not look at the bytes after it. The stress
  tester of the release gate found the fault: one changed bit made a flate
  block final, before the last bytes of the chunk. The content did not
  change, so the digest passed, and `--verify` accepted the damaged chunk.
  The second reader refused it. The same fault was in gzip and xz. For
  zstd, the decoder went on to a next frame, so an empty frame or a
  skippable frame after the frame was accepted. Both readers had this
  fault, so the stress tester could not find it. A changed bit cannot make
  such a frame: only a crafted chunk can, and in an encrypted archive the
  tag of the chunk refuses it. Now the zstd decoder finds the end of the
  frame from the headers of its blocks. `TestDecodeOfBytesAfterTheStream`,
  `TestZstdFrameLen` and `TestZstdFrameEnd` cover it.
- A list, an extraction or a `--verify` during an append now stops with
  exit 4 and "another eictar is changing this archive" (design.eml §9.6).
  An append writes in place, so until its trailer lands the file ends in
  its blobs. Before, the reader took that for damage: it gave exit 3, "not
  an eictar archive: bad magic", and named `--repair`. Now, when a reader
  finds damage, it tries the lock of the writers, and a held lock means a
  write in progress. A review of the code found the fault.
  `TestReadDuringAnAppend` covers it.
- `--repair` no longer removes a generation that was complete
  (design.eml §9.5). A crash leaves no trailer at the end of the file, but
  one changed byte in the newest trailer or index leaves a whole trailer
  there. Before, a repair then removed the whole newest generation, with no
  question. Now it stops with exit 3, gives the generation that it would
  restore and the bytes that it would remove, and changes nothing.
  `--discard-damaged` lets it remove the generation, and `--repair -n`
  shows what a repair does. A review of the code found the fault.
- The index refuses a chunk that is longer on disk than its plaintext, or
  than its plaintext and the tag when it is sealed (format.md §5). No
  writer makes one. Before, the length of one chunk in a crafted index made
  a reader allocate up to 4 GiB, outside `--memory-limit`. The second
  reader has the same check. A review of the code found the gap.

The tests:

- `tools/mutate`: the name of a mutant that removes a `!`, the first of its
  function, ended with a space. A line of `accepted.txt` cannot keep a
  space at its end, so no entry could accept such a mutant. The name now
  ends at the arrow. `TestKeys` covers it.
- The second reader (`tools/ectread`) refuses a gzip chunk with a reserved
  FLG bit set, as RFC 1952 says. eictar already refused it, because the
  gzip reader of `klauspost/compress` checks these bits. The reader of
  the Go standard library does not check them. The stress tester of the
  gate on 90d426c found the difference: one flipped bit in a gzip header
  made eictar refuse a copy that the second reader accepted. format.md §6
  now states the rule. `TestGzipReservedFlags` covers it.

The format is still 1.0. v1.1.4 reads every earlier archive, and earlier
versions read what it writes. v1.1.4 refuses a chunk with bytes after its
stream, or longer than its plaintext, but no version of eictar writes one.

**v1.1.5 is a security release.** It fixes the findings of the second
security review, `doc/Security_Audit_Pass_2.eml`, of v1.1.4. The review
has findings 13 to 44. It fixes 26 of them, each with a test, and documents
the other 6. It passed the release gate (testing.md §5, step 6) on 56c52d7:
1 hour of fuzzing for each target, and 8 hours of stress. The commits after
56c52d7 change only documents.

Two changes can stop a script that worked with v1.1.4:

- On `-c`, `--passphrase-file` or `--passphrase-env` without `-e` is a
  usage error, exit 2 (finding 18).
- `encrypt = true` in the configuration file applies to each operation on
  an existing archive, and a plaintext archive is then refused with exit 3
  (finding 26). Type `--encrypt=false` to turn it off for one run.

The changes:

- Extraction never goes through a symbolic link, also one inside the
  destination (design.eml §7.6). Before, `os.Root` followed a relative link
  that stayed inside the destination, and so did extraction. A directory `x`
  and a link `x -> .` in one archive gave the metadata of `x` to the
  destination itself: its mode, its times and its extended attributes, and
  as root its owner. A link that another user put in a directory of the
  destination sent the writes of root to another place in it: a restore of
  `/home` wrote the key of alice into the `authorized_keys` of bob. Now each
  directory of a member path is opened one name at a time, a link there is
  refused with exit 3, and each directory that is opened must be the one
  that was looked at. A member path through a link that the user made on
  purpose is refused too. The second review found both (findings 13 and
  14). `TestExtractDoesNotChangeTheDestinationThroughALink`,
  `TestExtractDoesNotFollowALinkInTheDestination`,
  `TestBeneathRefusesADirectorySwappedForALink` and
  `TestBeneathForgetsAReplacedDirectory` cover it.
- The archive path of `-f` is resolved in one pass (design.eml §9). The
  pass applies the rule of `fs.protected_symlinks` to each link that it
  follows, also a link inside the target of another link. Before, the rule
  looked only at the path as the user typed it, and `EvalSymlinks` then
  resolved the path a second time. A link that another user made between
  the two, or put inside the target of the user's own link, made a create
  by root replace `/etc/passwd` (findings 15 and 16). The open of the file
  that a create or a compact replaces must give the file that the pass
  found, or the program stops with exit 3. A file of another user at `-f`
  no longer gives its mode to the new archive: the new archive gets 0666
  less the umask, with no bit that the old file does not have. In a sticky
  directory that everyone can write, create refuses a file that neither the
  user nor the owner of the directory owns, with exit 3, as the kernel does
  for `fs.protected_regular` (finding 17). Through a link of the user's own
  to a file that does not exist yet, create now makes that file, and the
  link stays. Before, the create stopped with an error that said that
  another run made the file at the path.
  `TestCreateRaceWithAPlantedLink`, `TestCreateChecksALinkInsideALinkTarget`,
  `TestCompactChecksALinkInsideALinkTarget`,
  `TestCreateRefusesAFileSwappedBeforeItsOpen` and
  `TestCreateDoesNotTakeTheModeOfAnotherUsersFile` cover it.
- On `-c`, `--passphrase-file` or `--passphrase-env` without `-e` is a
  usage error, with exit 2 (design.eml §10.3). Before, the create read no
  passphrase and wrote the tree in the clear, with exit 0. The next read
  with the same source said that the archive was replaced or stripped
  (finding 18). The source does not stand for `-e`: `-e` must be given, on
  the command line or in a configuration file.
  `TestPassphraseSourceOnCreateNeedsEncrypt` covers it.
- The reader bounds the memory that the index decodes into, not only its
  bytes (design.eml §14.3, format.md §8.1). Before the decode,
  `decodedCost` reads the CBOR with the layout of the index types and adds
  the memory of each slice, map, string and pointer. An index that needs
  more than 8 times its decompressed bytes, or 1 MiB, is refused. A real
  index needs at most about 6 times. A codec parameter must be an integer
  or a text string, the catalog has at most 65536 entries, and an entry at
  most 64 parameters. Before, a plain archive of 7 KB with arrays of empty
  maps in a parameter made a listing use 4.2 GB, and one of 2,895 bytes
  with 4 million empty members 1.6 GB (finding 19). ectread applies the
  same rules to the catalog. `TestIndexOfEmptyMembersIsRefusedBeforeTheDecode`,
  `TestIndexWithNestedCodecParametersIsRefused`, `TestRealIndexesDecode`
  and `TestDecodedCost` cover it.
- `--repair` takes a trailer with damage in its magic alone for a trailer
  (design.eml §9.5). The last 96 bytes are a trailer when their CRC
  matches with the correct magic in place, and the index ends where the
  trailer starts. Then the repair stops with exit 3, as for other damage
  to a complete generation, and `--discard-damaged` removes the
  generation. Before, a repair looked only at the 8 bytes of the magic.
  One bad byte there made it take the generation for an interrupted write
  and remove it with exit 0 (finding 20). `TestRepairOfADamagedTrailer`
  and `TestEndsWithTrailer` cover it.
- Six small fixes from the second review:
  - An archive that names a codec that this build does not have gives
    exit 3, "too new or damaged", not exit 4 (finding 43). A codec name
    from the user stays a usage error, exit 2.
    `TestUnknownCodecInTheArchiveIsExit3` covers it.
  - On a terminal, `--info` escapes the codec names and parameters of the
    catalog, as the listing escapes names (design.eml §10.13). An archive
    could clear the screen and set the window title (finding 25).
    `TestInfoEscapesTheCatalogOnATerminal` covers it.
  - A failed write of the output gives exit 4. `-t`, `-tv`, `--info`, the
    summary of `--verify` and the list of `-n` ignored the error, and a
    script kept a short listing from a full disk with exit 0 (finding 31).
    `TestAFailedWriteOfTheOutputIsExit4` covers it.
  - A passphrase file that other users can write, or that a user other
    than you or root owns, gives a warning, as one that they can read does
    (design.eml §14.2). That user could put a passphrase of their own in
    it. The check is now of the open file, also on Windows (finding 32).
    `TestPassphraseFileThatOthersCanRead`, `TestPassphraseFileOwner` and
    `TestPassphraseFileACL` cover it.
  - An append, an update and a delete set the data key to zero when they
    end, as create and compact do (design.eml §14.2, finding 37).
    `TestAppendSetsItsKeysToZero` covers it.
  - Under `-h`, the open of the target of a link is with `O_NONBLOCK`, as
    the other opens of the walk are (design.eml §14.5). A link changed to
    a FIFO after the walk made the backup wait for ever (finding 39).
    `TestFollowedLinkToAFIFODoesNotWait` covers it.
- A directory given as the passphrase file is refused. On NetBSD a read of
  a directory returns its raw entries, and these bytes became the
  passphrase. The NetBSD CI job found it. `TestPassphraseFileErrors`
  covers it.
- The temporary file of a create has mode 0600 less the umask while create
  writes it, and gets its final mode at the end, just before the rename
  (design.eml §9). A user who opened it while it had the final mode, often
  0644, could read all that create wrote after (finding 30).
  `TestTheTemporaryFileOfCreateIsPrivate` covers it.
- The new archive of a create gets the group of the file that it replaces,
  as compact does. When the system does not permit that group, the new
  archive gets no group bits, and a warning says so. It had the group of
  the caller with the group bits of the old file, so that another group
  could read it (finding 29). `TestCreateKeepsTheGroup` and
  `TestCreateClearsTheGroupBitsThatItCannotKeep` cover it.
- Compact, `--change-passphrase` and `--encrypt-archive` keep the group of
  the archive alone when they cannot keep its owner, and clear the group
  bits when they cannot keep the group either (design.eml §9.3). They
  warned, but kept the group bits with the group of the caller, as create
  did before the fix of finding 29. `TestCompactKeepsTheGroupOrItsBits`
  covers it.
- The documentation findings of the second review are documented, with no
  change to the code or the format:
  - With `--encrypt-index`, the trailers still show, for each generation,
    the number of live members and the bytes that it added, until
    `--compact` (design.eml §14.1, finding 27). The length of the sealed
    index can show a guessed name (finding 28).
  - Shared content lets a small archive extract to a very large tree;
    `--info` shows the total (design.eml §14.3, finding 42).
  - An append to a plaintext archive put in the place of an encrypted one
    stores the new files in the clear, unless a passphrase file or variable
    is given (design.eml §14.4, finding 26). A truncation after an earlier
    trailer is a rollback (finding 36). The creation time in the header is
    not authenticated (finding 35).
  - An id can be given again after a compact; format.md §8.3 no longer says
    "never reused" (finding 44).
- `-e` on an operation on an existing archive says that the archive must be
  encrypted. eictar asks for the passphrase, and refuses a plaintext
  archive with exit 3 before it reads or writes anything (design.eml §10.3,
  finding 26). `-e` there was a usage error, so at a terminal an append to a
  plaintext archive put in the place of an encrypted one stored the new
  files in the clear. `encrypt = true` in the configuration file now applies
  to each operation on an existing archive too, not only to create. Type
  `--encrypt=false` to turn it off for one run. `--encrypt-archive` still
  refuses `-e`. `TestEncryptRefusesAPlaintextArchive` and
  `TestEncryptInTheConfigurationRefusesAPlaintextArchive` cover it.
- A reader refuses an index in which two blobs share a byte
  (format.md §8.4, finding 21). No writer makes one. Compact and `--encrypt-archive`
  copied such bytes once for each member that named them, so that a plain
  archive of 1 MB made one of 210 MB. `TestBlobsThatOverlapAreRefused`
  covers it.
- A reader refuses a member id of 0, or above 2^63 − 1
  (format.md §8.3, finding 22). An id of 2^64 − 1 made the next id of an append wrap to 0.
  Then the append took each old member for a new one, and shared an old
  blob with no check of it. The main reader also accepted id 0, which
  format.md does not permit. `TestIndexValidateRejects` and
  `TestTheHighestMemberID` cover it. `tools/ectread` has both checks too.
- `--repair` stops with exit 3, and changes nothing, when the trailers that
  it finds name more than 4 times the file size plus 1 GiB of index in
  total (design.eml §9.5, finding 23). A file with a trailer every 96 bytes,
  each one with a correct CRC and an index from the body start to itself,
  made the repair take time that grew with the square of the file size.
  `TestRepairStopsOnCraftedTrailers` covers it.
- Extraction, `--verify`, `--diff-extract` and `--encrypt-archive` keep
  closer to `--memory-limit` (design.eml §8.3, finding 24). The estimate
  for each worker now counts the memory of the decoder, which is a
  dictionary of the chunk size for xz. A sealed chunk is opened in place,
  and a worker uses its buffers again for each member. With
  `--memory-limit`, the program sets the soft memory limit of the Go
  runtime while the workers run, unless `GOMEMLIMIT` is set. On an
  encrypted archive with chunks of 256 MiB, `--verify --memory-limit 512M`
  used 1.34 GB with xz and 782 MB with zstd, and now uses 823 MB and
  291 MB.
- On Windows, extraction, the dry run and `--diff` refuse a member path
  that Windows reads as another path, with exit 3 (design.eml §7.5,
  finding 33). This is a path with `\` or `:`, a name that ends in a dot
  or a space, or a device name such as `NUL` or `aux.c`. Before, the
  directory `x\..` was the destination, and `f` and `f.` were one file.
  On Windows, two members whose paths differ only in case are a
  collision. The later member is extracted, and the earlier one is left
  out with a warning and exit 1, as after `--strip-components`.
  `TestWindowsRefusesNamesThatItReadsAsOtherPaths` and
  `TestWindowsCaseIsACollision` cover it.
- Extraction sets the owner, then the xattrs, then the mode
  (design.eml §7.7, finding 34). Linux removes `security.capability` when
  the owner of a file changes, so `-p --preserve-owner` as root restored a file
  capability, such as the one of `ping`, and then lost it with no error.
  `--diff-extract` as root reported a difference for each such file.
  `TestFileCapabilityOutlivesTheOwner` covers it.
- `--json` writes each C1 control character and each character that
  changes the direction of the text as `\uHHHH` (design.eml §10.13,
  finding 38). Before, only U+0000 to U+001F were escaped, so a crafted
  name could act on a terminal, or show as another name. A program that
  decodes the JSON gets the same names. `TestJSONEscapesTerminalControls`
  covers it.
- The program catches `SIGINT`, `SIGTERM` and `SIGHUP` (design.eml §9.12,
  finding 40). On one, it removes the temporary file of a create or a
  rewrite, and sets the terminal back after a passphrase prompt. Then it
  ends with the same signal, so a shell shows 130, 143 or 129. Before,
  Ctrl-C left `.NAME.create-*` beside the archive, with a part of the
  archive in it, and a prompt left the echo off. A signal that the program
  started with ignored, as under `nohup`, stays ignored.
  `TestSignalEndsTheProgramAfterTheCleanup`,
  `TestSignalRemovesTheFileOfACreate` and
  `TestSignalAtThePromptRestoresTheEcho` cover it.
- On Windows, a symbolic link or a junction in the path of `-f` is followed
  only when its owner is the caller, the owner of its directory, SYSTEM,
  the Administrators group or TrustedInstaller (design.eml §9, finding 41).
  Before, each one was followed, and a user needs no privilege to make a
  junction. Compact, `--change-passphrase`, `--encrypt-archive` and a create
  over the caller's own archive now keep the DACL of the archive. Before,
  the new file got the DACL that the directory gives to new files.
  `TestMayFollowOwner`, `TestJunctionOfAnotherUserIsRefused` and
  `TestRewriteAndCreateKeepTheACL` cover it.
- On Unix, the passphrase prompt now adds the function that turns the echo
  on again before it turns the echo off (finding 40). Before, it added the
  function after, and a signal between the two left the echo off.
  `TestSignalAtThePromptRestoresTheEcho` found it in CI: the test signals
  as soon as the echo is off. `TestSignalJustAfterTheEchoGoesOff` signals
  at that point each time.

The tests:

- The package `interrupt` is in the mutation step of the gate. Its first
  run found a change to the numbers that `Add` gives that no test detected:
  with two functions, numbers that count down from 0 wrap, and still give
  the right order. `TestCleanupRunsTheLastFirst` now keeps three. Four
  other changes were in code that only a child process ran, and a process
  that a signal ends gives no coverage. `toCatch` now chooses the signals,
  and `TestToCatchLeavesIgnoredSignals` tests it in the test process. The
  signals are each a `syscall.Signal` from the start, so the check of
  their type in `dieOf` and the second return of `exitCode`, which no
  signal could reach, are gone.
- The mutation step of the gate on 59878b1 found four entries of
  `tools/mutate/accepted.txt` that the tests now find. Each one changed the
  check of the room in the destination of a decoder, in `s2.go`,
  `stream.go` and `zstd.go`. The list called them equivalent, because the
  output is the same. Since finding 24, `TestDecodeMemory` gives the
  decoder a destination with exactly the room, and requires that the
  decoder allocates no more than `DecodeMemory`. These mutants then make a
  second buffer of the whole chunk, and the test finds it. The entries are
  removed.
- The mutation step of the gate on d2d7f0e found that no test on Linux
  ran `meta.IsReparsePoint`. Only the Windows code of `archive` calls it,
  so its version for the other systems is removed. On Linux,
  `meta.KeepAccess` does nothing and returns nil. Four changes at its
  calls in `CompactArchive` and `Writer.setFinalMode` can then change
  nothing, and are in `tools/mutate/accepted.txt` as of another platform.
- The mutation step of the gate on 0a566f1 reported 31 entries of
  `tools/mutate/accepted.txt` as found by the tests, and seven survivors
  in `archive`.
  - Of the entries that were run alone, each mutant passed the tests. Two
    entries were not run alone, and the tests did find them (see the gate
    on ef03937). Under the load of eight runs at once,
    `TestBlobsThatOverlapAreRefused` failed in 3 runs of 24,
    and so it found mutants that it does not test. Its case "a member one
    byte into another" moved the second member of the index into the first.
    The workers write the blobs in the order that they finish, so the first
    member of the index can have the last blob of the body. The moved blob
    then ended after the body, and the reader refused it for that first.
    The case now takes the first two blobs in the file. Under the same load,
    the old test failed 27 runs of 320, and the new one none.
  - `TestExtractFaultsAtTheParentOfALink`: a fault when the extraction
    makes the directory of a link that is not a member of the archive, as
    in an archive of `s/sym`. An extraction that ignored it was not found:
    in the archive of `TestExtractFaultsAreNeverSilent`, each directory
    was made before.
  - `TestExtractionWorkersAreBoundedByMemory` requires 0 bytes for an empty
    member. `TestLimitHeapCountsWhatIsInUse` requires a soft limit of the
    memory in use and what all the workers need. `checkSoftLimit` only
    required a limit of at least `--memory-limit`.
  - `TestRepairBudgetIsTheDocumentedOne` requires 4 times the file size
    plus 1 GiB, as eictar.1 says. `TestIndexBudgetAllowsExactlyTheBudget`
    requires that an index of exactly the budget that is left is read.
- The mutation step of the gate on ef03937 reported four entries of
  `tools/mutate/accepted.txt` as found by the tests, and one survivor in
  `archive`. Each mutant was run alone, and the tests find each one.
  - The check of the codec in `Reader.CodecName` is not equivalent.
    `Reader.workerMemory` calls `CodecName` for a member that it has not
    checked, and `TestExtractionWorkersAreBoundedByMemory` has a member
    with a codec that the index does not have. Since finding 24, a change
    to the check makes the test fail with an index out of range. A new case
    with the codec one past the catalog also finds the change of `>=` to
    `>`. The three entries are removed.
  - The entries for the check of `dir != "."` in `writeSymlink` and
    `extractHardlink` said that `MkdirAll` of "." makes nothing. The
    mutant does not call `MkdirAll` at all, so a link in a directory that
    is not a member has no directory. `TestExtractFaultsAtTheParentOfALink`
    finds it. The entries, and the same one for `extraction.parent`, are
    removed.
  - The survivor ignored an error of `MkdirAll` in `extraction.parent`.
    `writeSymlink` makes the directory before it calls `parent`, so for a
    link the directory is in the cache of the destination, and `MkdirAll`
    does nothing that can fail. `TestExtractFaultsAtTheParentOfALink` now
    also has a pipe in a directory that is not a member, `p/pipe`, and a
    fault there finds the mutant.
- The mutation step of the gate on b5d8275 ran `cli` for the first time
  since audit pass 2, and found three survivors in the escape of `--json`
  (finding 38).
  - `TestEscapeJSONShortAndClean` escapes a character in a string shorter
    than the 32 bytes that `escapeJSON` adds for the escapes. A change of
    `+ 32` to `- 32` then makes a negative capacity. The test of finding
    38 had long strings only.
  - The same test requires that JSON with no character to escape comes
    back as it is, with no copy. With no first check, the output was the
    same, and no test found it.
  - The error of the JSON encoder in `writeJSONList` cannot occur: each
    field has a type that JSON encodes, and Validate gives the codec
    parameters only integers and text strings. The change is in
    `tools/mutate/accepted.txt` as equivalent.

The format is still 1.0. v1.1.5 reads every archive that an earlier
version wrote, and earlier versions read what it writes. v1.1.5 refuses an
index with a codec parameter that is not an integer or a text string, with
two blobs that share a byte, or with a member id of 0 or above 2^63 − 1,
but no version of eictar writes one.

**After v1.1.5, not yet in a release.**

- The samples for a dictionary no longer depend on the position of a file in
  the tree (dictionary review, D1). Before, the held-out set of `train=auto`
  was every fourth sample, and a tree over the budget gave every k-th file. A
  tree that repeats a pattern of four files, `a.yaml`, `b.yaml`, `c.yaml` and
  `d.json` in each directory, lined up with the stride: the dictionary did
  not see some kinds, and `train=auto` gave an archive of 516 KB, against
  399 KB for `train=16K`. Now a hash of the archive path decides which files
  are held out and which are sampled (design.eml §4.2). The same tree gives
  394 KB with `train=auto`. No format change.
- `--memory-limit` now bounds the training of a dictionary (dictionary
  review, D2). Before, the samples (up to 100 MiB) and the trainers were
  outside the limit: on the Go module cache (635 MB), `-Z zstd:train=1M
  --memory-limit 256M` peaked at 0.86 GB, and a create with no dictionary
  peaks at 0.31 GB. Now the writer estimates the live heap of the trainer
  (130 MiB, plus 18 times its input, plus 620 times the dictionary size,
  which counts at most a quarter of the input), and takes the largest sample
  budget that fits in the limit, and at least 1 MiB. For `train=auto`, each
  candidate trains on the input that fits for its own size, two at once, and
  the final training on the input that fits for the chosen size. While it
  trains, the writer sets the soft memory limit of the Go runtime, and the
  estimate holds with it. The same create peaks at 0.34 GB. When the limit
  cuts the samples below 100 times the dictionary size, a notice says so,
  and the dictionary can be worse. Below the floor (149 MiB plus 620 times
  the dictionary size, which counts up to 256 KiB: 304 MiB for `train=1M` and `train=auto`, 159 MiB for
  `train=16K`), the training can go over the limit. With `train=auto`, the
  trials of the large sizes have a floor of their own, and a limit from 304
  MiB to about 435 MiB can be too small for them. Without `--memory-limit`,
  nothing changes. No format change (design.eml §4.2, §8.1).
- A failed append that cannot cut the archive back to its old length now
  says so (v1.1.5 review, B2-3). Before, the error showed only the first
  failure, and the archive could keep bytes after its old trailer with no
  warning. Now the error names the cause of the failed cut and says that
  `--repair` restores the last complete generation. The exit code is still 4.
- A file with more than 1024 extended attributes no longer stops the run
  (v1.1.5 review, B2-1 and B3-1). Before, create, append and update wrote
  all the data and failed at the end with exit 3. Create left no archive.
  Append and update left the old archive as it was. `-k` did not help. Now
  the first 1024 attributes, in byte order of the name, are archived, and
  one notice names the file and the number left out. `--diff` and
  `--diff-extract` make the same cut.
- A limit that the writer refuses to pass now gives exit 4, not 3 (v1.1.5
  review, B2-2). The limits are the member limit, too many chunks or data
  segments in one file, and an index that does not pass the checks at the
  end of the run. Exit 3 means that an archive failed a check. A reader
  that finds the same limit exceeded in an archive still gives exit 3.
- An option that the operation does not use is now a usage error, with exit
  2 (v1.1.5 review, B4-1 and B4-3). Before, `-xf a.ect -T list` extracted
  every member and exited with 0. It replaced each of the archive's files
  in the destination, not only the listed ones. The options are `-T`
  (create, append and update), `-O`, `-k`, `--overwrite` and `--newer-only`
  (extract), `--json` (list), and `-C` (create, append, update, extract,
  `--diff` and `--diff-extract`). A value from the configuration file does
  not cause the error.
- `--diff` now reports two members that are separate files in the archive
  and one file on disk (v1.1.5 review, B4-4). Before, `h/a` and `h/b` with
  the same content, then `rm h/b; ln h/a h/b`, gave "no differences". Now
  the second member is reported as
  `h/b: a hardlink of h/a on disk, not in the archive`, and the exit code
  is 1. A disk file that has a link outside the compared tree is not a
  difference.
- Documentation fixes from the v1.1.5 review (area 4, D1 to D15). The
  design, the README and testing.md now agree with the code. `-n` applies
  to `--repair`, and `--repair -n` takes the lock. design.eml §6.2 again
  gives exit 3 for bad KDF parameters. The option scopes and the option
  table of design.eml §10.4 name `--diff-extract` and `--discard-damaged`.
  design.eml §9.6 names all the writers that lock, and design.eml §10.7
  names all the exit causes. design.eml §14.3 gives the memory of a worker
  with the decoder. design.eml §12 lists the new source files, and
  design.eml §14.6 and the README name `Security_Audit_Pass_2.eml`. Seven
  links point to the right section. The README exit table gives exit 1 for
  a difference and the signal codes 129, 130 and 143. The package figure
  shows the `interrupt` package. testing.md names
  `TestNoOffsetOrEncWithoutABlob`.
- `--help` says what `-e` does on an existing archive: it refuses a
  plaintext archive, with exit 3.
- A file of one chunk or less (and 1 MiB or less), with the size of stored
  content, is read and hashed one time (v1.1.5 review, E6). Before, a file with the size of stored
  content was read into a hasher, and read again into a second one when its
  content was not in the archive. Each pass also made a 32 KiB copy buffer and
  a 16 KiB BLAKE3 hasher. Now the capturer reads the file into a buffer that
  it keeps, hashes it, looks it up, and on a miss gives the bytes and the
  digest to the pipeline (`Builder.AddBytes`). It also keeps one hasher and
  one copy buffer for all files. A larger file, and a file with holes, is
  still read two times. The archive is the same, byte for byte, for the same
  input. For 100 000 unique files of 3000 bytes (create, 3 runs): `-Z none -j 1`
  2.6-3.0 s to 1.3-1.6 s, `-Z zstd:level=3` 1.8-2.0 s to 1.2-1.4 s, default
  settings 2.3-2.4 s to 1.6-1.7 s (with `--no-dedup`: 1.5 s). For 100 000
  small text files with many copies, default settings: 1.6-1.8 s to 1.2 s.
  Files of 256 MiB (two-pass path): no change.
- Extraction gives the files of one directory to one worker (v1.1.5 review,
  E7). Before, batches of 32 consecutive files went to any free worker, so
  all the workers created and renamed files in one directory, and the kernel
  lock of that directory made them wait. Now the files are sorted by their
  parent directory, and a directory is one job. A directory that alone holds
  more than 1/N of the files or of the bytes is cut into parts of about
  1/(4N) of them, which go to different workers. Consecutive small
  directories are packed into one job of at most 32 files or 1 MiB. Extraction
  of many small files in many directories is faster with more workers. The
  extracted tree is the same. The order in which the files are written, and
  so the order of the messages (with `-v` or `--keep-going`), now follows the
  directories. No format change.
- Extraction, extraction to stdout and `--verify` decode the chunks of one
  large member on several goroutines (v1.1.5 review, E8). Before, each member
  was decoded on one goroutine, so a few large members used few CPUs, and
  extracting or verifying them took much longer than creating them. Now a
  run has as many slots as the memory bound allows workers. A worker holds
  one, and gives it back when it has no more work. A member of several chunks takes the free slots for
  helpers, which decode the chunks ahead while the member's own goroutine
  writes them in order. The memory bound is the same (slots times the cost of
  one worker), the error for a bad chunk is the same as before, and members
  of one chunk do not change. No format change.
- A decode with no `--memory-limit` sets a soft memory limit too (v1.1.5
  review, E8). With helpers on the free slots, one large member can use all
  the slots, and with no soft limit the heap grew to about twice its live
  size. Now extraction, extraction to stdout, `--verify`, `--diff-extract` and
  `--encrypt-archive` set the limit to the memory in use plus what the workers
  need, plus a headroom of a quarter of that, at least 64 MiB. The limit
  follows the live heap: while the run goes, it is raised to the live heap
  plus a headroom, which is the larger of a quarter of what the workers need
  and what is live beyond the chunk buffers that the workers hold now. The
  reader counts those buffers as they are made, grow or go to the collector.
  What the workers need is only an estimate from the largest chunk, and
  workers of small files hold much less. A fixed limit made the collector run
  all the time when the data of the run grew, as for `--diff-extract` of very
  many files. The peak memory of large members is lower, and the collector
  runs more often, so a run of many members uses somewhat more CPU time.
  `GOMEMLIMIT` still has priority. No format change.
- `--diff-extract` of many small files uses much less CPU time (v1.1.5
  review, T11 and T12). The byte comparison made two large blocks for each
  file, so the collector ran all the time and used most of the CPU time of the
  run. Now each worker makes its two blocks one time and uses them for every
  file. A block is only as large as the file needs, up to the block size. The
  worker memory that the memory bound and the soft limit count includes the
  two blocks. What the run reports is the same. No format change.
- `--keep-going` stops at once when the run stops (v1.1.5 review, D3). When
  the archive could not be written (disk full, `ulimit -f`, EIO, or too many
  members), each file after it also got the error of the run, with its own
  path. It counted as a failed member and the walk went on: 244 warnings for
  one failed write of 300 files, and each file was still opened. The pipeline
  now returns an error that is `pipeline.ErrStopped` and the error of the run,
  and `Builder.Stopped` tells a walk that the run has stopped. The walk ends
  at the next entry, before it opens, hashes (`-u` in digest mode) or warns
  of that entry, and `countOutcome` ends it on such an error. The run reports
  its own error once, with exit 4. A member that fails by itself (a file that
  cannot be read, or that has too many chunks) is still one failed member.
  This holds for create, append, update (also `-u`) and `--recompress`. No
  format change.
- A create, an append and `--recompress` keep their memory within the budget
  (v1.1.5 review, efficiency E2 and E3). The zstd encoder made all its
  states at the first call, so a create of one small file with 24 workers made
  24 states of 42 MB. It now makes a state only when a worker needs one: it
  is a pool of library encoders with one state each, and the frames are the
  same as before (a test compares them, with and without a dictionary).
  `--memory-limit` now counts the states: they use up to half of it, and the
  data has the rest, at least two chunks. These runs also set the soft memory
  limit of the Go runtime, as extraction does, unless `GOMEMLIMIT` is set. The
  limit follows the live heap, read once for each 1024 members, because the
  index and the table of dedup grow with the files, and a limit that they
  pass makes the collector run all the time (300000 empty files with
  `--memory-limit 64M`: 57 s of CPU, not 4 s). The limit bounds the data in
  flight and the states, not the index. On a machine with 32 CPUs, a create of
  100000 files of 3000 bytes went from 2.2 GB to 1.4 GB, and of one file of
  1 GiB of text from 1.9 GB to 1.3 GB. With `--memory-limit 512M`, it went
  from 0.81 GB to 0.53 GB, and with `--memory-limit 256M` from 0.59 GB to
  0.30 GB, in the same time. A limit close to one state plus two chunks costs
  time: 3 files of 300 MB of random data with `--memory-limit 64M` took 25%
  to 30% more wall time and 45% to 60% more CPU, with a third of the memory. The estimate of a zstd state counts the tables of
  a dictionary (80 MB at the best speed, not 44 MB), and the heap that was
  measured for the default and the better speeds (12 and 15 MiB). The README
  gave a quarter of the RAM as the default memory for data, but it is the
  smaller of that and 4 chunks for each worker (design.eml §8.1). The states
  are in design.eml §8.2. No format change.
- The test, gate, mutate and fuzz runs have a limit on their memory. Most
  tests create archives with one worker for each `GOMAXPROCS`, and each worker
  holds a zstd state of about 42 MB, so `make gate` filled the 62 GB of the
  machine. Now `make test`, `make test-race`, `make skips`, `make cover` and
  `make operational` set `GOMAXPROCS=4` (`TESTPROCS`), and the unit tests
  run 8 packages at once (`-p`, `TESTP`). The `archive` tests (no `-race`)
  went from 4.6 GB to 1.1 GB. The mutate step of the gate has a limit of
  8 GiB of address space for each process and `GOMEMLIMIT=2GiB`. `make fuzz`
  sets `GOMEMLIMIT=1GiB` and takes `FUZZPARALLEL`. No product code changed
  (testing.md §3).
- The writer refuses an index that its own reader refuses. Before, a create
  could finish with exit 0 and write an archive that no eictar could open,
  and replace a good archive: one member with more than 4194304 chunks (a
  file of more than 2 GiB with `--chunk-size 512`), a sparse file with more than
  4194304 data segments, or an index above 1 GiB. `Index.Encode` and
  `DecodeIndex` now call the same checks (the size, the memory, the bound of
  each array), and the old archive stays when `Close` refuses. An index that
  would expand more than the reader allows when compressed (200 times its
  size, and at least 64 MiB) is stored as it is. A
  file with too many chunks or segments fails as one member when the count
  is reached, with the advice to use a larger `--chunk-size`, and the
  member that passes 4194304 members, with the old members and the
  tombstones, is refused when it is recorded, not at `Close` after all the
  data is compressed. No format change (design.eml §5.3, format.md §8).
- Security fix to the memory bound of finding 19 (Security_Audit_Pass_2.eml).
  The walk that counts the memory of an index before the decode lost its
  place at a string field that held an array or a map, and ended early: an
  index of 1 MiB had a cost of 120 bytes, and the decode allocated 320 MiB
  before it refused the index. The walk now skips an item of the wrong type
  whole, and refuses bytes after the index, as the decoder does. The same
  gap was a key of a struct that is an array or a map: the decoder parses it
  in full before it drops it, and the walk did not count it. The walk now
  refuses such a key. No format change.
- Security fix, found by the v1.1.5 code review, with the threat model of
  finding 14 (Security_Audit_Pass_2.eml): root extracts into a tree where
  other users own directories. A pipe, a device node and a symbolic link got
  their owner, mode and times by name, after the node was made. The owner of
  the directory could swap the node for a hard link to another file on the
  same file system, between the two calls. Then the owner, the mode and the
  times of that file were set. A system with `fs.protected_hardlinks` set to 1, as
  Linux has by default, refuses such a link, but the BSDs and macOS do not.
  Now the node is made in a private directory of mode 0700 in its own
  directory, given its owner, mode and times there through the descriptor of
  that directory, and renamed into place. A private directory that is not
  owned by the user of the extraction, or that others can use, is refused,
  with exit 3. A platform that cannot make a pipe or a device node skips it
  at once, with no private directory. Windows sets the metadata of a link by
  name, as before (design.eml §7.7).
- A bad `--kdf-threads` or `--kdf-memory` is now a usage error, with exit 2,
  and the program finds it before any prompt (found by the v1.1.5 code review,
  B4-2). Before, `-c -e --kdf-threads 0` and `--kdf-memory 1` failed with exit
  4 after two entries of the passphrase, and so did a memory that the machine
  could not afford. `--change-passphrase --kdf-threads 0` had no effect, and
  exit 0. Now the options are checked with the rules of the format, together
  for `-c -e` and `--encrypt-archive`. A change of passphrase checks them with
  the values of the archive when it has read the crypto header, before the old
  passphrase is asked (design.eml §10.3, §9.7). No format change.
- Extraction now refuses a device number that the system cannot hold exactly
  (found by the v1.1.5 code review, B3-4). On Linux, `4097,1` was made as
  `1,1` (`/dev/mem`), and `1,1048579` as `1,3`, because the kernel keeps 32
  bits of the number. Now `mknodat` is not called, no node is made, and the
  member fails with an error that names the numbers and the path. `-t` and
  `--diff` still show the real numbers. No format change (design.eml §7.7).
  FreeBSD 12 and later holds every pair of 32-bit numbers, but x/sys has the
  layout of FreeBSD 11 and earlier (`major<<8|minor`). The two layouts
  differ for a major above 255 and for a minor with bits 8 to 15 set. For such
  a pair, the old layout made another device, and `create` stored the numbers
  wrongly. Now `meta` has the codec of FreeBSD 12 (`sys/types.h`) for
  both the node that is made and the numbers that are read.
- The zstd speed tables are keyed by the name of the speed, and know the
  `ultra` speed of a later version of klauspost/compress (levels 18 to 22).
  The tables were keyed by the constants of the library, and a speed that was
  not in them gave a memory of 0. With a library that has ultra, a create at
  `level=19` held 1.72 GB with `--memory-limit 512M`, where level 12 held
  0.57 GB. Now `ultra` has a row (window 8 MiB, 52 MB of base, or 84 MB for a
  window above 4 MiB, and 11 MB more with a dictionary), and a speed that has
  no row is an error, not a 0. The release in go.mod, v1.20.5, has
  no ultra speed and does not change. With a library that has ultra, a create
  of the Go module cache (635 MB, 32 CPUs) at `level=19` took about 2 to 8
  times as long as at 12, depending on the settings (1.21 s and 6.32 s with
  no limit, 2.1 s and 16.0 s with `--memory-limit 512M`, 4.4 s and 9.8 s with
  `train=64K`), and made an archive 1.3% smaller. The peaks with
  `--memory-limit 512M` were 558 MB and 575 MB. No format change
  (design.eml §10.2).
- The documents now say that a state of the best speed has a fixed size, about
  34 MiB of tables in the library, whatever the size of the input. A small
  tree with many workers has a large peak: on `src/` (2.7 MB) at level 12,
  157 MB with `-j4` and 1,098 MB with `-j32`, and 87 MB with
  `-j32 --memory-limit 256M`. A lower `-j` or a `--memory-limit` avoids the
  cost, and the archive is the same. No code change (design.eml §8.2).
- A path that does not exist now stops `-c`, `-r` and `-u` first. Before, the
  run asked for the passphrase twice, did the dictionary pass, and only then
  reported the path. With `-e` and `train=auto`, a mistyped name gave the
  prompts and a notice about the dictionary before the error. Now each
  requested path gets an `lstat` before the prompt, the archive file and any
  dictionary work. A link that leads nowhere exists and is archived without
  `-h`, and a path that an exclusion removes is not checked. The exit code is
  the same (4).
- The error of a path no longer has the name of an `os.Root` call. It read
  `statat Missing: no such file or directory`, and now reads
  `stat Missing: no such file or directory`.
- With `train=auto`, a tree with too few files to measure a dictionary on had
  the notice "a dictionary saves less than its own size", which was not the
  reason. Now the notice is "there are too few files to measure a dictionary
  on". The old notice stays for a measurement that finds no gain.
- Optimisation O1 (from `doc/gemini-review.eml`): `crypt.Keys` now derives
  `contentKey` once in `NewKeys`, returns a defensive copy from `ContentKey()`,
  and zeroes `contentKey` alongside `dataKey` in `Zero()`. Before, every call
  to `newDigest` on an encrypted archive ran HKDF-SHA-256 per member. No
  format change.
- Optimisation O2 (from `doc/gemini-review.eml`): workers now reuse BLAKE3
  hashers and copy buffers across members instead of allocating per file.
  `decoderSet` reuses a hasher across `writeMember` calls (extract, `--verify`,
  `--diff-extract`, and `--encrypt-archive` pass A); `--encrypt-archive` keeps
  its pass A hashers per worker in `decodeInParallelWith` and reuses its pass B
  hasher and chunk buffers across members; `--diff` and `--diff-extract` keep one hasher and one 32 KiB copy
  buffer per worker; `-u --update-mode=digest` reuses `capturer`'s hasher and
  scratch buffer; and `allZero` reads into the caller's reusable buffer instead
  of allocating 64 KiB per sparse gap. No format change.
- Optimisation O3 (from `doc/gemini-review.eml`): `--compact` now wraps the
  destination file in a 1 MiB `bufio.Writer` (hidden behind a `writerOnly`
  adapter so `io.Copy` does not bypass the buffer via `*os.File.ReadFrom`)
  across `copyDicts` and `copyBlobs`, flushing once after `copyBlobs`. Before,
  each small dictionary or member blob issued a separate write syscall. No
  format change.
- Optimisation O4 (from `doc/gemini-review.eml`): `writeJSONList` (`-t --json`)
  now streams each `jsonMember` through `escapeJSON` into a 64 KiB
  `bufio.Writer` instead of building a `[]jsonMember` slice and buffering the
  full JSON array in memory. Output is byte-for-byte identical; peak memory
  during JSON listing is now constant rather than proportional to member count.
  No format change.
- Optimisation O5 (from `doc/gemini-review.eml`): `Index.Validate` now builds
  a single `byID` map (`map[uint64]*Member`) shared across duplicate-ID checks,
  `validateData`, and hardlink target checks instead of allocating two separate
  ID maps. In `format/cost.go`, `fieldsOf` now caches struct field layouts at
  package level in a `sync.Map` instead of running reflection on every
  `DecodeIndex` call. No format change.
- Optimisation O6 (from `doc/gemini-review.eml`): replaced `strings.Split`
  with `strings.SplitSeq` in `fsutil.IsStoredPath`, `fsutil.WindowsNameProblem`,
  and `fsutil.Pattern.Match`; replaced `strings.ToUpper` with
  `strings.EqualFold` in `isWindowsDevice` and `pattern + "/"` with an
  allocation-free boundary check; and added `fsutil.CleanPatterns` so
  `excludeMembers`, `selectByPattern`, `walker`, and `differ` clean glob
  patterns once per run instead of on every `(pattern, path)` check. No format
  change.
- Optimisation O7 (from `doc/gemini-review.eml`): small syscall, channel, and
  allocation savings across six packages:
  `codec.NewEncoderWith` no longer wraps `zstdEncoder` in a redundant `limited`
  channel; `codec.ValidateParams` checks codec parameters in `cli` without
  building and closing an encoder; `Writer.useDictionary` passes precomputed
  `sizes` and `caps` into `chooseDictSizeWith`; `recompressBlobs` reuses one
  `decoderSet` across members; `pipeline.Builder.worker` seals freshly
  compressed chunks in place; `crypt` AAD helpers and
  `Trailer.UnmarshalWithAnyMagic` use stack-allocated arrays; and
  `RepairArchiveWith` reuses keys derived during `OpenWith` when the newest
  trailer is intact but its index is damaged, avoiding a second Argon2id run.
  (`Spool.Spill` on an empty spool was intentionally left unchanged: switching
  an empty spool to disk mode is required to avoid budget deadlocks when
  `acquireFor` spills a member before its first chunk finishes.) No format
  change.
- Optimisation O8 (from `doc/gemini-review.eml`): `differ.walk` now prunes
  excluded directories on disk under `--strip-components` via a new
  `walkOptions.excludeFunc` predicate (`differ.excludedStripped`) whenever a
  disk path is excluded by `--exclude` or `--exclude-regex` under every
  stripped prefix, avoiding unnecessary traversal of large excluded
  directories such as `node_modules` or `.git`. No format change.
- Security fix S1 (from `doc/gemini-review.eml`, Windows): replaced the
  two-pass `checkLinks` + `filepath.EvalSymlinks` implementation in
  `resolve_windows.go` with a single-pass resolver bounded by `maxLinks` (40),
  matching `resolve_other.go`. Every symbolic link and junction - including
  nested links inside a link target - is now checked with `mayFollowLink`
  before its target is expanded. No format change.
- Security fix S2 (from `doc/gemini-review.eml`, FreeBSD/NetBSD): removed
  `bufPtr` and the stored `uintptr` variable in `meta/xattr_extattr.go`,
  converting `uintptr(unsafe.Pointer(&buf[0]))` inline at each `Extattr*`
  call site with `runtime.KeepAlive` on the buffer and file handle. No format
  change.
- Security fix S3 (from `doc/gemini-review.eml`): `--passphrase-file`
  (`cli/passphrase.go`) now refuses non-regular files (such as `/dev/zero` or
  `/dev/null`), caps its read to 64 KiB + 1 byte via `io.LimitReader` (refusing
  first lines longer than 64 KiB), and zeroes any discarded `\r`, `\n`, and
  trailing bytes in the backing slice before returning. No format change.
- Security fix S4 (from `doc/gemini-review.eml`): `passphraseSource.prompt`
  (`cli/passphrase.go`) now zeroes the first passphrase buffer (and any
  partial second buffer) when the confirmation read fails. Also made
  `TestDiffDevice` ignore `null:mtime` so concurrent writes to `/dev/null` on
  macOS CI runners do not flake the test. No format change.
- Security fix S5 (from `doc/gemini-review.eml`): `PlanExtract` (`-xn`) now
  opens an existing destination with `openBeneath` instead of `os.OpenRoot`
  (and checks directory members too), so a dry-run extraction refuses internal
  symbolic links in the destination just as real extraction does. No format
  change.
- Security fix S6 (from `doc/gemini-review.eml`): `Reader.validateMemberRanges`
  now enforces `(d.Enc != nil) == r.hdr.Encrypted()` for every dictionary and
  `(m.Enc != nil) == r.hdr.Encrypted()` for every member with a blob, so
  mismatched encryption metadata is rejected at `Open` with `ErrCorruptIndex`
  (exit 3) instead of failing later as an I/O error (exit 4). No format change.
- Bug fix I1 (from `doc/gemini-review.eml`, Unix): `renameNew` in
  `archive/file_other.go` now falls back to `os.Rename` only when `os.Link`
  fails with an unsupported-link error (`EPERM`, `EOPNOTSUPP`, `ENOTSUP`,
  `ENOSYS`, or `EXDEV`), returning unrelated errors such as `ENOSPC` or
  `EACCES` directly; and ignores a post-link `os.Remove` failure once
  `newpath` is already committed. No format change.
- Bug fix I5 (from `doc/gemini-review.eml`): added `--workers`,
  `--memory-limit`, `--chunk-size`, `--spill-threshold`, `--keep-going`, and
  `--progress` to the command-line `scoped` validation table in
  `cli/options.go` so typing them on operations that ignore them returns exit
  2, while values from configuration files remain ignored cleanly. No format
  change.
- Bug fix I2 (from `doc/gemini-review.eml`): `sampleTree` in `archive/dict.go`
  now keys `picked` by exact stored path (`map[string]bool`) instead of 64-bit
  FNV-1a hash (`map[uint64]bool`), avoiding both hash-collision ambiguity and
  re-hashing every path on the second walk. No format change.
- Security note S7 (from `doc/gemini-review.eml`, Unix): clarified the
  `makeStage` refusal messages in `archive/stage_unix.go` (separating owner
  mismatch from group/other mode bits and noting parent default POSIX ACLs as
  a possible cause) and documented the fail-closed default-ACL behavior in
  `doc/design.eml` §7.7. No format change.
- Bug fixes I6 (from `doc/gemini-review.eml`): guarded `m.Digest[:8]` with
  `len(m.Digest) >= 8` for shared-content members in `cli/ops.go`
  `longColumns`; cleared `d.scratch = nil` after the normal close in
  `archive/diff.go` so the deferred close does not run a second time; added
  `runtime.KeepAlive(p)` after `unix.Syscall` in `meta/sys_freebsd.go`
  `mkfifoat`; and refused `Generation == math.MaxUint64` in `OpenAppend` and
  `CompactArchive` to prevent generation wraparound to 0. No format change.
- Bug fix I4 (from `doc/gemini-review.eml`, 32-bit): `parseSize` in
  `codec/zstd.go` now parses into `int64` via `strconv.ParseInt` and checks
  `math.MaxInt` before converting to `int`, so `1<<40` no longer overflows
  `int` at compile time on 32-bit targets (`386`, `arm`). No format change.
- Bug fix I3 (from `doc/gemini-review.eml`): parenthesized `(key ^ seed) +
  0x9e3779b97f4a7c15` in `mixKey` (`archive/dict.go`) so operator precedence
  matches standard splitmix64 and its comment. No format change.
- Bug fix I7 (from `doc/gemini-review.eml`): under `-h` (`--dereference`),
  `walker.walk` (`archive/walk.go`) now records every entered directory's
  resolved path in `w.entered`, not only directories reached through a symlink,
  so a symlink pointing back to a real ancestor directory is caught on the
  first link without traversing the ancestor a second time. No format change.
- Auto-dictionary improvement D1 (from `doc/gemini-review.eml`): `sampleTree`
  and `sampleMembers` now skip files larger than 128 KiB (`sampleMaxFile`) so
  large files do not dilute dictionary samples or inflate `total`; `sampleTree`
  deduplicates identical sample content (scaling `total` by the unique ratio)
  when dedup is enabled, and `sampleMembers` skips shared-content members
  (`m.Data != 0`); and `pickSamples` stops at the first sample that exceeds
  remaining budget once non-empty so tail packing does not skew the sample size
  distribution. No format change.
- Auto-dictionary improvement D2 (from `doc/gemini-review.eml`): under
  `--memory-limit`, when `train=auto` chooses a dictionary size whose sample
  budget (`inputCap`) is larger than the initial `MaxDictSize`-based `budget`
  and the tree has more than `budget` bytes of small files, `useDictionary`
  drops the initial samples and resamples up to `inputCap` before final
  training (instead of clamping to the initial `trainFloor` and emitting a
  spurious memory-limit cut warning). No format change.
- Auto-dictionary improvement D3 (from `doc/gemini-review.eml`): `bestTrial`
  now stops immediately when the first candidate (4 KiB) has no positive net
  gain, and `runTrials` drops its lookahead from 2 to 1 once `misses == 1` so
  no speculative large candidate is launched past a pending second miss. No
  format change.
- Auto-dictionary improvement D4 (from `doc/gemini-review.eml`):
  `chooseDictSizeWith` now requires the winning candidate's net gain to be at
  least 1% (`trialMinSaving = 0.01`) of the estimated compressed size without
  a dictionary (`base * total / heldBytes`), skipping the full `100 * size`
  final training pass when the payoff is negligible. No format change.
- Auto-dictionary improvement D5 (from `doc/gemini-review.eml`): replaced the
  independent Bernoulli 1/4 `splitHeldOut` with a deterministic exact 1-in-4
  split (`len(samples)/heldOut` lowest samples by `mixKey(s.key, seedHeldOut)`,
  breaking ties by path) to eliminate small-tree split variance while remaining
  order-independent. No format change.
