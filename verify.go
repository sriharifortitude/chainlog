package chainlog

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"
	"time"
)

// Kind classifies what Verify found wrong.
type Kind string

const (
	// KindRecord: a line that is not a canonical record.
	KindRecord Kind = "record"
	// KindSeq: a gap, a repeat, or a log that does not start at 1.
	KindSeq Kind = "sequence"
	// KindPrev: an entry's previous-hash is not the hash of the entry before it:
	// something was removed, inserted or reordered here.
	KindPrev Kind = "chain"
	// KindHash: an entry's hash does not match its contents: it was altered.
	KindHash Kind = "hash"
	// KindTime: a timestamp that is not RFC 3339.
	KindTime Kind = "time"
	// KindTornTail: the file ends in an incomplete record.
	KindTornTail Kind = "torn-tail"
	// KindSignature: the checkpoint is not validly signed by the given key.
	KindSignature Kind = "signature"
	// KindTruncated: the log is shorter than a signed checkpoint says it was.
	KindTruncated Kind = "truncated"
	// KindRewritten: the log has an entry the checkpoint covers, with a different hash.
	KindRewritten Kind = "rewritten"
)

// Problem is something wrong with the log. Everything from Seq onward cannot be trusted.
type Problem struct {
	Kind    Kind
	Seq     uint64 // the entry concerned, when there is one
	Message string
}

func (p Problem) Error() string { return p.Message }

// Result is the outcome of Verify.
type Result struct {
	// Entries is how many entries were verified before any problem.
	Entries uint64
	// Head is the last verified entry; zero when Entries is 0.
	Head Entry
	// Problem is the first thing found wrong, or nil.
	Problem *Problem
	// Warnings are things that are suspicious but prove nothing, such as a
	// clock that went backwards.
	Warnings []string
	// CheckpointOK is true when a checkpoint was given and the log is consistent with it.
	CheckpointOK bool
	// Ahead is how many entries the log holds beyond the checkpoint.
	Ahead uint64
}

// OK reports whether the log verified completely.
func (r Result) OK() bool { return r.Problem == nil }

// Verify reads the whole log and checks every link of the chain.
//
// If cp is not nil, its signature is checked against pub and the log must
// contain the entry it pins, with the same hash. A log shorter than the
// checkpoint was truncated; a log with a different entry at that position was
// rewritten. Verify returns an error only when the log cannot be read at all;
// tampering is reported in Result.Problem.
func Verify(path string, cp *Checkpoint, pub ed25519.PublicKey) (Result, error) {
	var res Result
	if cp != nil {
		if err := cp.Verify(pub); err != nil {
			res.Problem = &Problem{Kind: KindSignature, Seq: cp.Seq, Message: err.Error()}
			return res, nil
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return res, err
	}
	defer f.Close()

	reader := bufio.NewReaderSize(f, 64*1024)
	prevHash := Genesis
	var prevTime time.Time
	var atCheckpoint string
	next := uint64(1)

	for {
		line, err := readLine(reader)
		if errors.Is(err, io.EOF) {
			if len(line) > 0 {
				res.Problem = &Problem{Kind: KindTornTail, Seq: next, Message: fmt.Sprintf("the log ends in an incomplete record after entry %d (a crash during a write, or a truncated copy); `repair` removes it", next-1)}
				return res, nil
			}
			break
		}
		if errors.Is(err, errRecordTooLong) {
			res.Problem = &Problem{Kind: KindRecord, Seq: next, Message: fmt.Sprintf("entry %d: %v", next, err)}
			return res, nil
		}
		if err != nil {
			return res, err
		}
		fail := func(kind Kind, format string, args ...any) (Result, error) {
			res.Problem = &Problem{Kind: kind, Seq: next, Message: fmt.Sprintf(format, args...)}
			return res, nil
		}

		e, perr := ParseEntry(line)
		if perr != nil {
			return fail(KindRecord, "entry %d: %v", next, perr)
		}
		if e.Seq != next {
			return fail(KindSeq, "entry %d is numbered %d (expected %d): entries were removed, repeated or reordered", next, e.Seq, next)
		}
		claimedPrev, perr := HashBytes(e.Prev)
		if perr != nil {
			return fail(KindRecord, "entry %d: %v", next, perr)
		}
		if claimedPrev != prevHash {
			return fail(KindPrev, "entry %d does not follow entry %d: its previous-hash is not that entry's hash", next, next-1)
		}
		want := Hash(e.Seq, e.Time, e.Data, claimedPrev)
		if e.Hash != fmt.Sprintf("%x", want[:]) {
			return fail(KindHash, "entry %d was altered: its hash does not match its contents", next)
		}
		at, terr := time.Parse(time.RFC3339Nano, e.Time)
		if terr != nil {
			return fail(KindTime, "entry %d has a timestamp that is not RFC 3339: %q", next, e.Time)
		}
		if !prevTime.IsZero() && at.Before(prevTime) {
			res.Warnings = append(res.Warnings, fmt.Sprintf("entry %d is dated %s, before entry %d (%s): the writer's clock went backwards", next, e.Time, next-1, prevTime.UTC().Format(time.RFC3339Nano)))
		}
		prevTime = at
		prevHash = want
		if cp != nil && e.Seq == cp.Seq {
			atCheckpoint = e.Hash
		}
		res.Entries = next
		res.Head = e
		next++
	}

	if cp != nil {
		switch {
		case res.Entries < cp.Seq:
			res.Problem = &Problem{Kind: KindTruncated, Seq: res.Entries + 1,
				Message: fmt.Sprintf("the log ends at entry %d but the signed checkpoint covers entry %d: %d entries were removed", res.Entries, cp.Seq, cp.Seq-res.Entries)}
		case atCheckpoint != cp.Hash:
			res.Problem = &Problem{Kind: KindRewritten, Seq: cp.Seq,
				Message: fmt.Sprintf("entry %d is not the entry the signed checkpoint pinned: history was rewritten and the chain recomputed", cp.Seq)}
		default:
			res.CheckpointOK = true
			res.Ahead = res.Entries - cp.Seq
		}
	}
	return res, nil
}

var errRecordTooLong = errors.New("a record is longer than the limit")

// readLine reads one newline-terminated line without the newline. At the end of
// the file it returns io.EOF together with any trailing bytes that had no
// newline. A line longer than MaxRecordBytes is an error, so a hostile file
// cannot make the reader allocate without limit.
func readLine(r *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		chunk, err := r.ReadSlice('\n')
		line = append(line, chunk...)
		if len(line) > MaxRecordBytes+1 {
			return nil, fmt.Errorf("%w (%d bytes)", errRecordTooLong, MaxRecordBytes)
		}
		switch {
		case err == nil:
			return bytes.TrimSuffix(line, []byte("\n")), nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		default:
			return line, err
		}
	}
}
