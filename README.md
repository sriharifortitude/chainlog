# chainlog

[![CI](https://github.com/sriharifortitude/chainlog/actions/workflows/ci.yml/badge.svg)](https://github.com/sriharifortitude/chainlog/actions/workflows/ci.yml)

A tamper-evident append-only log. Each entry carries the hash of the one before it,
so changing, deleting or reordering a record breaks every record after it. Signed
checkpoints, kept elsewhere, catch the two attacks a hash chain cannot catch alone:
truncating the end and rewriting the tail. Go, standard library only, MIT.

## What it is for

Audit trails are only worth something if you can show they were not edited
afterwards. Application logs live in a file or a database that the people being
audited, or an intruder who has become one, can usually write to. chainlog does not
stop anyone writing; it makes a change **visible**, and it is precise about when:

<!-- demo:start -->
```
$ chainlog verify testdata/audit.log
OK: 8 entries, newest #8 e8b88a1859e61f4206bd7ac78e29b9219be6322161963d2ea0354659137b81ec
    no checkpoint given, so removal or rewriting of the end of the log would not be noticed

$ chainlog verify testdata/tampered.log
FAILED: entry 2 was altered: its hash does not match its contents
  1 entries verified before the problem; nothing from entry 2 on can be trusted

$ chainlog verify testdata/truncated.log
OK: 4 entries, newest #4 23eaa1893651639e3c7b120975f9e4c64371767be2c13f71c3502d1ebdd18ab7
    no checkpoint given, so removal or rewriting of the end of the log would not be noticed

$ chainlog verify testdata/truncated.log --head testdata/head.json --pub testdata/pub.json
FAILED: the log ends at entry 4 but the signed checkpoint covers entry 6: 2 entries were removed
  4 entries verified before the problem; nothing from entry 5 on can be trusted

$ chainlog verify testdata/rewritten.log
OK: 8 entries, newest #8 0134abd0e90ffdb3a5ee8e15a2d09973c307a28fe5e99ff7b0026988fa46d0e4
    no checkpoint given, so removal or rewriting of the end of the log would not be noticed

$ chainlog verify testdata/rewritten.log --head testdata/head.json --pub testdata/pub.json
FAILED: entry 6 is not the entry the signed checkpoint pinned: history was rewritten and the chain recomputed
  the chain is consistent for all 8 entries, but it contradicts the signed checkpoint: nothing from entry 6 on can be trusted

$ chainlog verify testdata/audit.log --head testdata/head.json --pub testdata/pub.json
OK: 8 entries, newest #8 e8b88a1859e61f4206bd7ac78e29b9219be6322161963d2ea0354659137b81ec
    checkpoint #6 (signed 2026-10-09T09:20:00Z by ba0a6041c97c6fae) matches; the log is 2 entries ahead of it
```
<!-- demo:end -->

Read the middle of that carefully, because it is the point of the design.
`truncated.log` and `rewritten.log` **pass** `verify` on their own. A shorter log is a
valid log, and an attacker who rewrites the tail and recomputes every hash produces a
chain that is perfectly consistent. Only a signed checkpoint, which the attacker
cannot forge, shows either one.
[ADR 1](docs/adr/0001-threat-model.md) has the full table of what is and is not
detected. The short version: edits, deletions, insertions and reorderings anywhere
are caught by the chain; removal or rewriting at the **end** needs a checkpoint stored
somewhere the log's writer cannot reach.

## Usage

```bash
go install github.com/sriharifortitude/chainlog/cmd/chainlog@v0.1.0

chainlog keygen --key signing.json --pub signing.pub.json   # keep signing.json off the logging host
chainlog append audit.log "alice exported report 42"
echo "bob deleted user 7" | chainlog append audit.log
chainlog append audit.log --lines < events.txt               # one entry per line

chainlog verify audit.log
chainlog checkpoint audit.log --key signing.json --out head.json   # then store head.json elsewhere
chainlog verify audit.log --head head.json --pub signing.pub.json
chainlog show audit.log --from 100 --count 20
chainlog repair audit.log --yes                              # remove a half-written last record
```

Exit codes: 0 verified, 1 the log failed verification (the output says which entry and
why), 2 a usage error or an unreadable file. `checkpoint` refuses to sign a log that
does not verify. `repair` removes only an *incomplete* final record, the debris of a
crash during a write; it never touches a complete record, because a damaged complete
record is evidence.

As a library:

```go
log := chainlog.Open("audit.log", chainlog.Options{})
entry, err := log.Append("alice exported report 42") // on disk (fsync) before it returns

res, err := chainlog.Verify("audit.log", &checkpoint, publicKey) // checkpoint may be nil
if !res.OK() { /* res.Problem.Kind, .Seq, .Message */ }
```

## The format

Records are canonical JSON lines; the hash is SHA-256 over length-prefixed binary
fields, not over the JSON. [`docs/FORMAT.md`](docs/FORMAT.md) specifies both exactly, with
a worked example, and [`scripts/verify_independent.py`](scripts/verify_independent.py)
verifies a log from that document alone, sharing no code with the Go implementation.
CI runs it on logs the Go tool writes, including payloads with quotes, backslashes,
newlines, U+2028 and emoji.

## Tested

```bash
go test -race ./...    # 37 tests and 2 fuzz targets; benchmarks with -bench .
```

Every kind of tampering has its own test and names the entry and the kind of problem:
an edited payload, a fixed-up hash, a deleted, repeated, swapped or inserted entry, a
non-canonical record, a garbage or blank line, CRLF conversion, a bad timestamp, a
record too long to read, a torn final write, a wrong key, an edited checkpoint. Two
tests state the limits so they cannot be forgotten: rewriting the whole tail passes
without a checkpoint and fails with one, and so does truncation.

Concurrency is tested with eight goroutines on separate handles and with four real
processes appending to one file; the processes found a Windows bug in the first
version's lock handling (see [ADR 3](docs/adr/0003-a-lock-file-not-flock.md)).
Appending is O(1) in the length of the log: it reads only the end of the file.
Measured on the Windows laptop this was built on, appending took about 23 ms at 100
entries and at 200,000, and verifying took about 0.45 s per 100,000 entries. I suspect
most of the append time is creating and deleting the lock file, but I have not profiled
it, and I have not measured Linux.

I broke the code in 20 places on purpose (the hash inputs, the canonical-form check, each
chain check, the truncation and rewrite checks, torn-tail handling, the key ID in the
signature, no-overwrite for key files, the stale-lock rule, the payload and UTF-8 limits,
the length limit on reading, the clock warning, and `checkpoint` signing a bad log) to check
the tests fail. 19 were caught. The 20th, a fast path in `Repair`, changes nothing a caller
can observe, so no test can catch it.

Fixtures in `testdata/` are produced by `scripts/mkfixtures` with a fixed clock and a
fixed demonstration key whose private half is never written to disk. CI regenerates them
and fails if they differ.

**Not tested:** against a power failure or a file system that lies about `fsync`, which
I cannot reproduce here; or on a network file system. Appends are written in one
`write` call and followed by `fsync`, which is the standard approach, and a crash
mid-write leaves a torn final record that `verify` reports and `repair` removes. I have
not had a third party review the format or the design.

## Limits

- **Tamper-evident, not tamper-proof.** Nothing here stops a deletion; it makes one
  visible, and only under the conditions in the table in ADR 1.
- **The clock is the writer's.** Timestamps are not independently trustworthy. A clock
  that steps backwards is reported as a warning.
- **No confidentiality.** Entries are plain text. Encrypt before appending if the
  content is sensitive.
- **Not a compliance product.** It is one technical building block for log integrity.
  It does not satisfy any regulation by itself; those require a process around the log.
- **One checkpoint scheme.** Checkpoints are external files you must store and compare;
  there is no built-in transparency log, Merkle proof or network anchoring.

## Licence

MIT.
