# 0001. What a hash chain protects, and what needs a checkpoint

**Status:** accepted

## Decision

chainlog is a **tamper-evident** log, not a tamper-proof one. It makes
unauthorised changes detectable under stated conditions; it cannot prevent
them. The conditions are part of the design:

| An attacker who can write the log file... | Detected? |
| --- | --- |
| edits the payload or timestamp of one entry | yes: its hash no longer matches |
| edits an entry and recomputes its hash | yes: the next entry's `prev` no longer matches |
| deletes, repeats, inserts or reorders entries | yes: sequence numbers and links break |
| rewrites **every entry from some point on** and recomputes all the hashes | **no, unless a signed checkpoint covers that region** |
| removes entries from the **end** of the log | **no, unless a signed checkpoint is newer than the cut** |
| holds the signing key as well | no: they can sign the forged history |
| deletes the file | no: nothing remains to compare with |
| changes what the writer's clock says | no: timestamps are the writer's word |

A checkpoint is the sequence number and hash of the newest entry, signed with
Ed25519. It pins the log's state at a moment. It only helps if it is kept where the
log's writer cannot alter it (another host, a ticket, a WORM bucket, a
printout in a safe) and if the signing key is not on the machine being protected.

## Reasoning

A hash chain on its own proves less than people assume. Each hash is computed
from public data, so anyone who can rewrite the file can rewrite every hash after
the edit and produce a log that verifies. `testdata/rewritten.log` is exactly
that, and `TestRewritingTheWholeTailPassesWithoutACheckpointAndFailsWithOne`
keeps the fact from being forgotten. Truncation is the same problem seen from the
other end: a shorter log is a valid log.

The only things that defeat them are information the attacker does not have (a
signing key) or a copy the attacker cannot reach (a checkpoint stored elsewhere).
So the design makes the checkpoint a first-class output, and makes `verify` say,
every time it runs without one, that it cannot see the end of the log being cut.

## What this is not

It is not a substitute for write-once storage, for shipping logs to a separate
collector, or for an RFC 3161 timestamp authority, which would be the right way to
make the clock trustworthy. It is a way to make *tampering visible* when those
are not available, or in addition to them. It makes no claim to satisfy any
regulation; those require a process around the log, not a file format.
