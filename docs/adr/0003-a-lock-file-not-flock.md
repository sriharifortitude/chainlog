# 0003. A lock file, not flock

**Status:** accepted

## Decision

Writers serialise on `<log>.lock`, created with exclusive-create and removed
after the append. A lock older than ten seconds is presumed to belong to a
crashed writer and is cleared. A writer that cannot take the lock within five
seconds fails with `ErrLocked`. Both are options.

## Reasoning

An append is a read of the last entry, then a write that depends on it. Two
writers doing that at once would both chain from the same entry and fork the log,
which `verify` would then report as tampering. They must be serialised, across
processes as well as goroutines.

`flock`, `fcntl` and `LockFileEx` are the textbook answer, and each is a
different system call on a different platform; the standard library exposes none of
them in a portable form. Using them means either a dependency (this project has none
at runtime and one is a cost in a security tool) or per-platform code that has to be
tested on each. Exclusive file creation is portable, needs no dependency and is
easy to reason about.

It was tested with eight goroutines and with four real processes. The processes
found a bug in the first version: on Windows, creating the lock file while another
writer's delete is completing fails with "access denied" rather than "exists".
Contention is now retried on either error, with jitter, and a persistent "denied"
after the full timeout is reported as the permissions problem it is.

## Costs

- The ten-second staleness rule is a guess. A writer that pauses for longer
  between taking the lock and writing (a stopped process) could have its lock
  cleared and race a second writer. An append takes milliseconds, so this needs a
  stalled process, but it is possible.
- Creating and deleting a file per append is slow where file operations are slow:
  about 23 ms per append on the Windows machine this was developed on, the same for
  a 100-entry log and a 200,000-entry log. Throughput on Linux was not measured.
  A batching writer is the obvious answer if one is needed.
- Exclusive create is reliable on local file systems and on modern NFS; a log on a
  network file system with weaker semantics should have one writer.
