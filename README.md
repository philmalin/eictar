# eictar

eictar is an archiver like `tar`. It compresses each file separately, and it
can encrypt each one. The index is at the end of the archive. Thus eictar can:

- list an archive without a read of its content
- extract one file without a decompression of the files before it
- append, update and delete files without a new copy of the archive
- limit damage to the files whose bytes are damaged

```
$ eictar -cf home Documents
eictar: creating home.ect
$ eictar -tvf home.ect
drwxr-xr-x  phil/phil       0       -     -  -              2026-09-25 22:53:21  Documents
-rw-r--r--  phil/phil  288894   32498  88.8%  zstd:level=12  2026-09-25 22:53:21  Documents/numbers.txt
$ eictar -xf home.ect -d /tmp/restore Documents/numbers.txt
```

## Features

- **Compression for each file**: zstd (the default, at level 12), xz, gzip,
  flate and s2, or none. Each append can use a different codec. `--list-codecs` shows
  the codecs and their parameters.
- **Dictionaries**: `-Z zstd:train` learns the text that the files share,
  such as license headers and imports, and stores it once in the archive.
  Many small, similar files then compress better, and each file can still be
  extracted alone. eictar measures the dictionary size on the files.
- **Encryption** (`-e`): XChaCha20-Poly1305 over chunks, with a key that
  Argon2id derives from a passphrase. Each file has its own subkey.
  `--encrypt-index` also hides the names, sizes and times.
- **Selection** by path, glob or regular expression. `-R RE` keeps only
  the paths that the expression matches in full, when you add files and
  when you list, extract, check or delete them. `-n` shows what a command
  would write or delete, and changes nothing.
- **Identical files stored once**: a file whose content the archive already
  holds shares that data, in the same run or in a later append.
  `--no-dedup` stores each copy in full.
- **Changes in place**: `-r` appends, `-u` adds only what is out of date,
  and `--delete` removes. Each change writes a new generation after the old
  one, so a crash cannot damage what the archive held before. `--compact`
  removes the old generations.
- **Checks**: each file has a BLAKE3 digest. `--verify` checks every digest
  and every authentication tag without an extraction. `--diff` compares the
  archive with the files on disk. `--diff-extract` also extracts each file
  and compares it byte by byte, before you remove the source. `--repair`
  recovers an archive after a crash in the middle of a change.
- **Metadata**: permissions, owners, times, hardlinks, symbolic links, sparse
  files, extended attributes and POSIX ACLs (on Linux), pipes and device nodes.
- **Parallel work**: `-j` workers compress and encrypt, inside a memory
  limit.

## Install

With Go 1.27 or later:

```
go install github.com/philmalin/eictar/src/cmd/eictar@latest
```

Or download a binary for your platform from the
[releases](https://github.com/philmalin/eictar/releases) page. Each release
has a `SHA256SUMS` file.

Or build from a clone:

```
make build            # the binary is .build/eictar
make check            # the unit and operational tests
man ./doc/eictar.1    # the manual page
```

Tab completion for bash is in `completions/eictar.bash`, and in each
release archive for Linux, macOS and the BSDs. To load it in each new shell
with the bash-completion package, copy it to
`~/.local/share/bash-completion/completions/eictar`. Without that package,
add `source /path/to/eictar.bash` to `~/.bashrc`.

## Common tasks

### Create, list and extract

```
eictar -cf photos Pictures             # makes photos.ect
eictar -tf photos                      # the paths
eictar -tvf photos                     # a long listing, as tar -tv
eictar -xf photos                      # extract here
eictar -xf photos -d /tmp/restore      # extract into /tmp/restore
```

The conventional extension is `.ect`. `-c` adds it to a name with no
extension, and the other operations find `photos.ect` by the name `photos`.
A name that is a directory gets `.ect` even when it has a dot, so
`eictar -cf v1.5 v1.5` makes `v1.5.ect`.
Paths are stored relative: `-C DIR` changes to DIR first, so that
`eictar -cf home -C ~ Documents` stores `Documents/...`.

With no options, eictar uses these defaults:

| Setting | Default |
|---|---|
| compression | zstd at level 12 |
| chunk size | 4 MiB |
| workers (`-j`) | three quarters of the CPUs, rounded down, at least 1 |
| memory for data in flight | the smaller of a quarter of the RAM and 4 chunks for each worker |
| identical files | stored one time (`--no-dedup` turns this off) |
| encryption | off |
| extraction | replaces existing files, and restores permissions (less the umask) and times, not owners |

`eictar --show-config` shows each setting, and where its value came from.

### Encryption

```
eictar -cef secret Documents                    # asks for a passphrase two times
eictar -cef secret --encrypt-index Documents    # also hides the names and sizes
eictar -tf secret                               # asks for the passphrase
eictar -xf secret --passphrase-file ~/.secret   # for a script: the first line of the file
eictar --change-passphrase -f secret            # asks for the old one, then the new one
eictar --encrypt-archive -f plain               # encrypts an archive made without -e
```

You choose encryption when you create the archive. Every later operation
uses the same passphrase, and eictar asks for it for every operation, a
listing too. Without `--encrypt-index`, the names, sizes and times are still
readable with other tools, but the content is not. Use `--encrypt-index` to
keep them secret too. The number of files in each generation, and the bytes
that each generation added, stay readable until `--compact`.

`--encrypt-archive` encrypts an archive that was made without `-e`. The
file is then encrypted, but copies of its old unencrypted contents can
remain in free disk space, snapshots and backups. Thus `-e` at create is the
safe way to keep data private.

### Compression

```
eictar -cf a Documents                     # zstd, level 12 (the default)
eictar -cf a -Z zstd:level=3 Documents     # faster, a little larger
eictar -cf a -J Documents                  # xz: smaller, slower
eictar -cf a -z Documents                  # gzip
eictar -cf a -Z s2 Documents               # very fast, larger
eictar -cf a -Z none Documents             # no compression
eictar --list-codecs                       # every codec and its parameters
```

The zstd library of eictar has four speeds, not 22 levels. Levels 1 and 2
are the fastest, 3 to 5 the default speed, 6 to 9 better, and 10 to 22 the
best. Thus `level=12` and `level=19` make the same archive. (A later version
of the library makes 18 to 22 a slower, smaller ultra speed.) On source code,
level 12 is about 5% smaller than level 3 and about 3 times slower to
create. Extraction is as fast at every level.

### Many small, similar files: a dictionary

```
eictar -cf src -Z zstd:train project           # a dictionary of the best size
eictar -cf src -Z zstd:train=64K project       # a dictionary of 64 KiB
```

`train` learns the text that the files share, such as license headers and
imports, and stores it one time in the archive. Each file can still be
extracted alone. The gain is largest for many small text files, and near
zero for large or compressed files. `train` alone measures the dictionary
size that makes the smallest archive. When no dictionary saves more than
its own size, eictar uses none, and says so. A later `-r` or `-u` with
`train` uses the same dictionary.

For large files, `long` gives zstd a larger window. The window works only
inside one chunk, so give a chunk size to match:

```
eictar -cf images -Z zstd:long --chunk-size 128MiB disk-images
```

### Backups: add, update, delete and compact

```
eictar -uf home -C ~ --update-mode different Documents   # add only what changed
eictar -rf home -C ~ Documents/new.txt                   # add, replacing an older copy
eictar --delete -f home Documents/old                    # mark as deleted
eictar --compact -f home                                 # remove deleted data and old copies
eictar --compact -f home --recompress xz                 # the same, and encode everything again
```

Each change adds a new generation after the old one. A crash does not damage
what the archive held before, and `eictar --repair -f home` removes an
incomplete generation. If the newest generation was complete and is damaged,
`--repair` stops and changes nothing. `--repair -n` shows what it would
remove, and `--discard-damaged` removes it. Deleted and replaced files keep their space until
`--compact`. Use `--update-mode different` for backups: the default,
`newer`, misses a file that a restore from backup made older.

### Select files

```
eictar -xf home Documents/letters              # a directory and its contents
eictar -tf home '*.pdf'                         # a name at any depth
eictar -cf src --exclude '*.o' project          # leave files out
eictar -xf home -R 'Documents/.*\.pdf'          # a regular expression, on the whole path
eictar -cf src --exclude-regex '.*/build' project
eictar -cnf src -R '.*\.go' project            # -n: show the paths, write nothing
```

A regular expression must match the whole stored path, such as
`Documents/2026/tax.pdf`. In an expression, `.` is any character, so write
`\.` for a dot, and put the expression in single quotes.

`-n` (`--dry-run`) works with `-c`, `-r`, `-u`, `-x` and `--delete`. It
shows each path that the command would write or delete, with the same
selection as a real run, and changes nothing. With `-v`, a word before each
path tells what happens to it: `add`, `replace`, `extract` or `delete`.

`--strip-components N` removes the first N components of each path on
extraction, as in tar: `eictar -xf project-1.2 --strip-components 1`
extracts `project-1.2/src/main.go` as `src/main.go`. When two members get
one path, the later one is extracted, with a warning and exit 1. `--diff`
takes the option too, to compare the tree that such an extraction writes.

### Check an archive

```
eictar --verify -f home       # decode everything, and check every digest
eictar --diff -f home -C ~    # what changed on disk since the archive
eictar --info -f home         # size, codecs, dictionaries, shared content, dead space
eictar -tvvf home             # the long listing, with digests and totals
```

Before you remove the files that you archived, use `--diff-extract`. It
extracts each member into a scratch directory, compares the copy with the
file byte by byte, and removes the copy. It is slow, but it does not
depend on the digests, and it uses the same code as a restore:

```
eictar --diff-extract -f home -C ~ Documents
```

The scratch directory goes in `$TMPDIR`, or `/tmp`. `--scratch-dir DIR`
chooses another. It needs space for the largest files that the workers
compare at the same time.

In `-tv`, a file that shares the data of an identical file ends with
`same as PATH`.

### Settings in a file

Put the settings that you always use in `~/.eictarrc`:

```ini
workers = 8
exclude = *.o

[codec.zstd]
level = 12
train = on
```

An option on the command line wins over the file: `-Z zstd:train=off`
turns `train` off for one run. `--no-config` ignores the file and the
`EICTAR_*` variables.

## Exit status

| Code | Meaning |
|------|---------|
| 0 | Success |
| 1 | Some files failed, under `--keep-going`. Also: `--diff` or `--diff-extract` found a difference, or two members had the same path after `--strip-components` or on Windows, and one was left out. |
| 2 | A usage error. Nothing was changed. |
| 3 | The archive failed a check: damage, a wrong passphrase, or a failed tag |
| 4 | Any other error, for example I/O |
| 129, 130, 143 | A signal ended eictar. It first removed its temporary file. |

## Platforms

Linux, macOS, FreeBSD, NetBSD, OpenBSD and Windows, on amd64 and arm64.
The CI workflow runs every test on each of these platforms. Some metadata is
not available on each platform: the manual page gives the details. On
Windows, eictar records no owner, no mode and no extended attributes. The
Windows release is a `.zip` file with `eictar.exe`.

## Security notes

- eictar asks for the passphrase for every operation on an encrypted
  archive, a listing too. Without `--encrypt-index`, other tools can still
  read the names, sizes, times and owners of the files, but not their
  content.
- An encrypted archive detects any change to its content or its index. A
  plain archive detects damage, but not a person who writes it again.
- eictar asks for a passphrase only when an archive is encrypted. Thus a
  plaintext archive that someone puts in the place of yours gives no
  prompt, and an append to it stores your new files in the clear. Give `-e`
  on each operation, or set `encrypt = true` in the configuration file:
  eictar then refuses a plaintext archive with exit 3.
- Extraction restores nothing that gives privilege: no setuid bits, no file
  capabilities or other privileged attributes, and no owner. `-p` restores
  exact modes and those attributes. Use it only for an archive that you
  trust.
- Suppose that other users can add files to a tree that you archive again
  and again, and can see the size of the archive. Then use `--no-dedup` and
  no `train`: shared content and dictionaries let them test for a guessed
  file.
- [`doc/Security_Audit.eml`](doc/Security_Audit.eml) records the security
  review of v1.0.1 and the fixes of v1.0.2, and the follow-up reviews of
  v1.0.3 and of v1.0.6 (`--diff` and `-n`).
- [`doc/Security_Audit_Pass_2.eml`](doc/Security_Audit_Pass_2.eml) records
  the second review, of v1.1.4: findings 13 to 44. v1.1.5 fixed 26 of them,
  and documents the other 6.
- A change of passphrase does not remove old copies of the archive. Such a
  copy still opens with the old passphrase.
- On a terminal, eictar escapes control characters in names, so that a name
  in an archive from someone else cannot change what the terminal shows. To
  a pipe, names are exact; `--json` is the safe form for scripts.

## Documentation

- [`doc/eictar.1`](doc/eictar.1): the manual page.
- [`doc/format.md`](doc/format.md): the archive format, for a person who
  writes another reader.
- [`doc/design.eml`](doc/design.eml): the design and the reasons for it.
  It is in EML. `doc/design.html` is the same document, to read in a
  browser, and its figures are in `doc/fig`.
- [`doc/testing.md`](doc/testing.md): the tests, and the evidence that
  they give: mutation testing, a second reader, faults of the disk, fuzzing,
  models of the protocols, and the release gate.
- [`doc/history.md`](doc/history.md): the milestones, and the changes of
  each release.

## License

eictar is free software under the GNU General Public License, version 3
([`LICENSE`](LICENSE)). The license does not grant the right to use the
name "eictar" for a modified version: see [`TRADEMARKS.md`](TRADEMARKS.md).

eictar is built with third-party Go modules under the MIT and BSD licenses.
[`THIRD_PARTY.md`](THIRD_PARTY.md) lists them, with their license texts.
