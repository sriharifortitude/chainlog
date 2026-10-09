#!/usr/bin/env python3
"""Verify a chainlog file using only docs/FORMAT.md.

This shares no code with the Go implementation. If the two ever disagree about
what a valid log is, one of them, or the specification, is wrong; CI runs this
against logs the Go tool wrote to catch that. It checks the chain, not
checkpoint signatures (Ed25519 is not in the Python standard library).
"""

import hashlib
import json
import re
import struct
import sys
from datetime import datetime

DOMAIN = b"chainlog/v1\x00entry\x00"
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def entry_hash(seq: int, ts: str, data: str, prev: bytes) -> str:
    t, d = ts.encode(), data.encode()
    message = DOMAIN + struct.pack(">Q", seq) + struct.pack(">I", len(t)) + t + struct.pack(">I", len(d)) + d + prev
    return hashlib.sha256(message).hexdigest()


def canonical(record: dict) -> bytes:
    # Go's encoding/json with HTML escaping off: ensure_ascii=False keeps UTF-8, and the
    # separators drop all whitespace. U+2028/2029 are the one place Go still escapes.
    text = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
    return text.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029").encode()


def verify(path: str) -> tuple[bool, str]:
    with open(path, "rb") as f:
        raw = f.read()
    if not raw:
        return True, "empty log"
    if not raw.endswith(b"\n"):
        return False, "the file does not end in a newline (incomplete final record)"
    prev = bytes(32)
    count = 0
    for number, line in enumerate(raw[:-1].split(b"\n"), start=1):
        try:
            record = json.loads(line, object_pairs_hook=dict)
        except ValueError as e:
            return False, f"line {number}: not JSON: {e}"
        if list(record) != ["seq", "time", "data", "prev", "hash"]:
            return False, f"line {number}: members are not exactly seq, time, data, prev, hash in order"
        if canonical(record) != line:
            return False, f"line {number}: not in canonical form"
        if record["seq"] != number:
            return False, f"line {number}: seq is {record['seq']}"
        if not (HEX64.match(record["prev"]) and HEX64.match(record["hash"])):
            return False, f"line {number}: prev/hash are not 64 lowercase hex digits"
        if bytes.fromhex(record["prev"]) != prev:
            return False, f"line {number}: prev is not the previous record's hash"
        want = entry_hash(record["seq"], record["time"], record["data"], prev)
        if record["hash"] != want:
            return False, f"line {number}: hash does not match its contents"
        try:
            datetime.fromisoformat(record["time"].replace("Z", "+00:00"))
        except ValueError:
            return False, f"line {number}: time is not a timestamp"
        prev = bytes.fromhex(record["hash"])
        count += 1
    return True, f"{count} entries, newest {prev.hex()}"


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: verify_independent.py LOG")
    ok, message = verify(sys.argv[1])
    print(("OK: " if ok else "FAILED: ") + message)
    sys.exit(0 if ok else 1)
