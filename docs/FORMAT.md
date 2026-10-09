# Log format, version 1

A log is a file of records, one per line, each terminated by a single `\n`
(LF). An empty file is a valid empty log. The file must not be converted to CRLF
or re-encoded: a record is rejected unless it is byte-for-byte canonical.

## Record

A record is a JSON object with exactly these members, in exactly this order,
with no whitespace between tokens:

```
{"seq":1,"time":"2026-10-09T08:37:00Z","data":"...","prev":"<64 hex>","hash":"<64 hex>"}
```

| member | type | meaning |
| --- | --- | --- |
| `seq` | integer | 1 for the first record, then +1 each; no gaps, no repeats |
| `time` | string | RFC 3339 UTC timestamp, nanoseconds when non-zero, exactly as hashed |
| `data` | string | the payload, valid UTF-8, at most 262,144 bytes before escaping |
| `prev` | string | 64 lowercase hex digits: the previous record's `hash`; 64 zeros for `seq` 1 |
| `hash` | string | 64 lowercase hex digits, defined below |

JSON strings use Go's `encoding/json` escaping with HTML escaping off:
`"` `\` and control characters are escaped (`\n`, `\r`, `\t`, `\u00XX` for
the rest), U+2028 and U+2029 are written as ` ` / ` `, and all other
characters are written as UTF-8. A record that is valid JSON but differs from
this form in any byte (key order, spacing, escaping, an extra member) is
**invalid**, so every entry has one representation. The longest accepted
record is 525,312 bytes.

## Hash

```
hash = SHA-256(
    "chainlog/v1\0entry\0"        // 19 bytes, including the two NULs
 || seq                           // 8 bytes, big-endian
 || len(time) || time             // 4-byte big-endian length, then the UTF-8 bytes
 || len(data) || data             // likewise
 || prev                          // the 32 raw bytes, not the hex text
)
```

The hash covers the timestamp text as written, not a parsed time, so there is
nothing to normalise. Length prefixes mean that no byte can move between
fields without changing the hash.

A worked example: `seq` 1, `time` `2026-10-09T08:00:00Z`, `data` `first`, `prev`
32 zero bytes, gives `35089c76f467d63dd3f34b18fd16a3fe3da0fde7d2712a1143aadde84fc9674b`.

## Checkpoint

A checkpoint is a JSON file that pins one record:

```
{"version":1,"seq":6,"hash":"<64 hex>","time":"<RFC 3339>","key_id":"<16 hex>","sig":"<base64>"}
```

`sig` is an Ed25519 signature over

```
"chainlog/v1\0checkpoint\0" || seq (8 bytes BE) || hash (32 raw bytes)
 || len(time) || time || len(key_id) || key_id
```

`key_id` is the first 8 bytes of SHA-256 of the 32-byte public key, in hex. It
is inside the signed bytes, so a signature cannot be presented under another
key's name.

## Verifying

Read records in order. For each: parse and re-serialise it, requiring the same
bytes; require `seq` to be the expected next number; require `prev` to be the
previous record's `hash`; recompute `hash`; require `time` to parse. The first
failure ends the verification, and nothing from that record on is trusted.

With a checkpoint: verify the signature, then require the log to hold a record
with the checkpoint's `seq` and `hash`. Fewer records means the log was
truncated; a different `hash` at that `seq` means history was rewritten and
the chain recomputed.

`scripts/verify_independent.py` implements the chain rules above from this
document alone, without sharing code with the Go implementation.
