// Package chainlog is a tamper-evident append-only log.
//
// Every entry carries the SHA-256 hash of the entry before it, so changing,
// deleting or reordering any entry breaks the hash of every entry that follows.
// A signed checkpoint (the sequence number and hash of the newest entry, signed
// with Ed25519) pins the log's state at a moment; kept somewhere the log's
// writer cannot reach, it also makes truncation detectable.
//
// What this does and does not protect against is spelled out in the README and
// in docs/adr/0001-threat-model.md; read those before relying on it.
package chainlog

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"
)

const (
	// HashSize is the length in bytes of an entry hash.
	HashSize = sha256.Size

	// MaxDataBytes is the largest payload one entry may carry. It keeps every
	// record small enough to read back from the end of the file without
	// scanning the whole log.
	MaxDataBytes = 256 * 1024

	// MaxRecordBytes bounds one serialised line, newline excluded. The payload
	// can double in size when JSON-escaped, and the rest is a few hundred bytes.
	MaxRecordBytes = 2*MaxDataBytes + 1024

	entryDomain = "chainlog/v1\x00entry\x00"
)

// Genesis is the "previous hash" of the first entry: thirty-two zero bytes.
var Genesis = [HashSize]byte{}

// Entry is one record of the log.
type Entry struct {
	// Seq numbers entries from 1 with no gaps.
	Seq uint64 `json:"seq"`
	// Time is an RFC 3339 UTC timestamp with nanoseconds, exactly as hashed.
	// It is the writer's clock and is not independently trustworthy.
	Time string `json:"time"`
	// Data is the payload, valid UTF-8.
	Data string `json:"data"`
	// Prev is the hex hash of the previous entry (Genesis for the first).
	Prev string `json:"prev"`
	// Hash is the hex hash of this entry.
	Hash string `json:"hash"`
}

// Hash computes the hash an entry with these fields must carry.
//
// The input is length-prefixed binary, not JSON, so there is exactly one byte
// string for a given set of fields: no key order, whitespace, escaping or number
// formatting to normalise.
func Hash(seq uint64, ts, data string, prev [HashSize]byte) [HashSize]byte {
	h := sha256.New()
	h.Write([]byte(entryDomain))
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], seq)
	h.Write(n[:])
	writeField(h, ts)
	writeField(h, data)
	h.Write(prev[:])
	var out [HashSize]byte
	copy(out[:], h.Sum(nil))
	return out
}

type writer interface {
	Write([]byte) (int, error)
}

func writeField(w writer, s string) {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(s)))
	_, _ = w.Write(l[:])
	_, _ = w.Write([]byte(s))
}

// NewEntry builds the entry that follows prev.
func NewEntry(seq uint64, at time.Time, data string, prev [HashSize]byte) (Entry, error) {
	if len(data) > MaxDataBytes {
		return Entry{}, fmt.Errorf("data is %d bytes; the limit is %d", len(data), MaxDataBytes)
	}
	if !utf8.ValidString(data) {
		return Entry{}, errors.New("data is not valid UTF-8")
	}
	ts := at.UTC().Format(time.RFC3339Nano)
	sum := Hash(seq, ts, data, prev)
	return Entry{Seq: seq, Time: ts, Data: data, Prev: hex.EncodeToString(prev[:]), Hash: hex.EncodeToString(sum[:])}, nil
}

// Marshal returns the one canonical serialisation of the entry, without a
// trailing newline. A record in a log file must equal this byte for byte.
func (e Entry) Marshal() ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(e); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// ParseEntry reads one record. It insists on the canonical form: a record with
// a different key order, extra whitespace, an unknown field or an alternative
// escaping is rejected, so an entry has a single valid byte representation.
func ParseEntry(line []byte) (Entry, error) {
	var e Entry
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		return Entry{}, fmt.Errorf("not a valid record: %w", err)
	}
	if dec.More() {
		return Entry{}, errors.New("not a valid record: data after the object")
	}
	canonical, err := e.Marshal()
	if err != nil {
		return Entry{}, err
	}
	if !bytes.Equal(canonical, line) {
		return Entry{}, errors.New("record is not in canonical form")
	}
	return e, nil
}

// HashBytes decodes a hex hash, requiring exactly HashSize bytes.
func HashBytes(s string) ([HashSize]byte, error) {
	var out [HashSize]byte
	if len(s) != 2*HashSize {
		return out, fmt.Errorf("hash %q is not %d hex characters", s, 2*HashSize)
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return out, fmt.Errorf("hash %q is not hex", s)
	}
	copy(out[:], b)
	return out, nil
}
