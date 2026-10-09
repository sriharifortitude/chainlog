# 0002. One byte string per entry

**Status:** accepted

## Decision

An entry's hash is computed over length-prefixed binary fields, not over its
JSON, and a record in the file must equal the entry's canonical JSON byte for
byte. A record with the keys in another order, a space after a colon, a different
escape for the same character, an extra member or a CRLF line ending is invalid.
`docs/FORMAT.md` specifies both exactly, and `scripts/verify_independent.py`
verifies logs from that document alone.

## Reasoning

Hashing the JSON text invites the standard failure of signed JSON: two parsers
that agree on a document's meaning disagree on its bytes, and whoever can pick the
bytes can make a check pass for content that was never written. Canonicalisation
schemes exist, but each is itself a specification to implement correctly.

Length-prefixed fields avoid it. There is one byte string for a given (seq, time,
data, prev), nothing to normalise, and no way to move a byte between fields without
changing the hash (a test pins that `("ab","c")` and `("a","bc")` differ).

Requiring the file to be canonical too closes the other half: if the hash does not
cover the JSON but the JSON can vary, an editor could change the stored form of an
entry (and any tool that reads it) without changing its hash. Insisting on one form
means the file and the hash cannot drift apart.

The independent verifier is the test of this decision. It is under eighty lines of
Python following the spec, and CI runs it on logs the Go tool wrote. If it
disagrees with the Go code, one of them, or the spec, is wrong, which is what a
format specification is for. It already agrees on awkward payloads: quotes,
backslashes, newlines, U+2028 and emoji.

## Costs

A log cannot be pretty-printed, converted to CRLF by a transfer tool, or edited by
hand; `verify` will report the first altered line. That is the point, and it is
also a way for an innocent file conversion to look like an attack, so the message
says what is wrong with the record.
