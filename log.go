package chainlog

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"strconv"
	"sync"
	"time"
)

var (
	// ErrTornTail means the file does not end in a complete record, as after a
	// crash in the middle of a write. Appending would bury the damage, so Append
	// refuses; Repair removes the partial record explicitly.
	ErrTornTail = errors.New("the log ends in an incomplete record")
	// ErrCorrupt means the newest record is unreadable or does not match its hash.
	ErrCorrupt = errors.New("the newest record is corrupt")
	// ErrLocked means another writer held the log's lock for the whole timeout.
	ErrLocked = errors.New("the log is locked by another writer")
)

// Options tune a Log. The zero value is right for production.
type Options struct {
	// NoSync skips fsync after each append. Only tests and bulk imports should.
	NoSync bool
	// Now supplies the clock; nil means time.Now.
	Now func() time.Time
	// LockTimeout is how long Append waits for another writer; zero means five seconds.
	LockTimeout time.Duration
	// LockStaleAfter is the age after which a lock file is presumed abandoned by a
	// crashed writer; zero means ten seconds. An append takes milliseconds.
	LockStaleAfter time.Duration
}

// Log is an append-only log file. A Log is safe for concurrent use, and several
// processes may append to the same file: writers serialise on a lock file.
type Log struct {
	path string
	opts Options
	mu   sync.Mutex
}

// Open returns a Log for path. The file is created by the first Append.
func Open(path string, opts Options) *Log {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.LockTimeout == 0 {
		opts.LockTimeout = 5 * time.Second
	}
	if opts.LockStaleAfter == 0 {
		opts.LockStaleAfter = 10 * time.Second
	}
	return &Log{path: path, opts: opts}
}

// Path returns the file the log lives in.
func (l *Log) Path() string { return l.path }

// Append adds one entry and returns it. It does not return until the entry is
// on disk (unless Options.NoSync is set).
func (l *Log) Append(data string) (Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	unlock, err := l.lock()
	if err != nil {
		return Entry{}, err
	}
	defer unlock()

	last, ok, err := readLast(l.path)
	if err != nil {
		return Entry{}, err
	}
	seq := uint64(1)
	prev := Genesis
	if ok {
		seq = last.Seq + 1
		if prev, err = HashBytes(last.Hash); err != nil {
			return Entry{}, fmt.Errorf("%w: %v", ErrCorrupt, err)
		}
	}
	entry, err := NewEntry(seq, l.opts.Now(), data, prev)
	if err != nil {
		return Entry{}, err
	}
	line, err := entry.Marshal()
	if err != nil {
		return Entry{}, err
	}
	if len(line) > MaxRecordBytes {
		return Entry{}, fmt.Errorf("record is %d bytes; the limit is %d", len(line), MaxRecordBytes)
	}

	f, err := os.OpenFile(l.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640)
	if err != nil {
		return Entry{}, err
	}
	// One write of the whole line, so a crash leaves either nothing or a prefix.
	if _, err := f.Write(append(line, '\n')); err != nil {
		_ = f.Close()
		return Entry{}, err
	}
	if !l.opts.NoSync {
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return Entry{}, err
		}
	}
	return entry, f.Close()
}

// Head returns the newest entry, or ok=false for an empty or missing log.
func (l *Log) Head() (entry Entry, ok bool, err error) {
	return readLast(l.path)
}

// lock takes the log's lock file, waiting for another writer and clearing a lock
// whose writer has evidently died.
func (l *Log) lock() (unlock func(), err error) {
	lockPath := l.path + ".lock"
	deadline := time.Now().Add(l.opts.LockTimeout)
	for {
		f, err := os.OpenFile(lockPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			_, _ = f.WriteString(strconv.Itoa(os.Getpid()))
			_ = f.Close()
			return func() { _ = os.Remove(lockPath) }, nil
		}
		// Contention shows up as "exists", and on Windows also as "access denied"
		// while another writer's delete of the lock file is still completing.
		// Anything else is a real failure.
		exists := errors.Is(err, fs.ErrExist)
		if !exists && !errors.Is(err, fs.ErrPermission) {
			return nil, err
		}
		if info, statErr := os.Stat(lockPath); exists && statErr == nil && time.Since(info.ModTime()) > l.opts.LockStaleAfter {
			_ = os.Remove(lockPath)
			continue
		}
		if time.Now().After(deadline) {
			if exists {
				return nil, ErrLocked
			}
			return nil, err // still denied after the whole timeout: a permissions problem, not a busy lock
		}
		time.Sleep(time.Duration(2+rand.IntN(8)) * time.Millisecond)
	}
}

// readTail reads from the end of the file just far enough to contain a line break
// before its final byte, which is where the last record starts. It begins with a
// few kilobytes, so appending to a log of small records costs a small read however
// long the log is, and grows the window only for a record that needs it, up to the
// largest record there can be.
func readTail(f *os.File, size int64) ([]byte, error) {
	limit := int64(MaxRecordBytes + 2)
	window := int64(4096)
	for {
		if window > size {
			window = size
		}
		buf := make([]byte, window)
		if _, err := f.ReadAt(buf, size-window); err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		if window == size || window >= limit || bytes.LastIndexByte(buf[:len(buf)-1], '\n') >= 0 {
			return buf, nil
		}
		window *= 4
	}
}

// readLast returns the final entry by reading only the end of the file.
func readLast(path string) (Entry, bool, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Entry{}, false, nil
	}
	if err != nil {
		return Entry{}, false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return Entry{}, false, err
	}
	size := info.Size()
	if size == 0 {
		return Entry{}, false, nil
	}

	buf, err := readTail(f, size)
	if err != nil {
		return Entry{}, false, err
	}
	window := int64(len(buf))
	if buf[len(buf)-1] != '\n' {
		return Entry{}, false, ErrTornTail
	}
	body := buf[:len(buf)-1]
	start := bytes.LastIndexByte(body, '\n') + 1
	if start == 0 && window < size {
		return Entry{}, false, fmt.Errorf("%w: the last record is longer than %d bytes", ErrCorrupt, MaxRecordBytes)
	}
	entry, err := ParseEntry(body[start:])
	if err != nil {
		return Entry{}, false, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	prev, err := HashBytes(entry.Prev)
	if err != nil {
		return Entry{}, false, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	want := Hash(entry.Seq, entry.Time, entry.Data, prev)
	if entry.Hash != fmt.Sprintf("%x", want[:]) {
		return Entry{}, false, fmt.Errorf("%w: its hash does not match its contents", ErrCorrupt)
	}
	return entry, true, nil
}

// Repair removes an incomplete final record, the debris of a crash during a
// write, and returns how many bytes it removed. It touches nothing else: a log
// whose complete records are damaged is not repaired, it is evidence.
func (l *Log) Repair() (removed int64, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	unlock, err := l.lock()
	if err != nil {
		return 0, err
	}
	defer unlock()

	f, err := os.OpenFile(l.path, os.O_RDWR, 0)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return 0, err
	}
	size := info.Size()
	if size == 0 {
		return 0, nil
	}
	buf, err := readTail(f, size)
	if err != nil {
		return 0, err
	}
	window := int64(len(buf))
	if buf[len(buf)-1] == '\n' {
		return 0, nil
	}
	cut := bytes.LastIndexByte(buf, '\n') + 1
	if cut == 0 && window < size {
		return 0, fmt.Errorf("%w: the final record is longer than %d bytes", ErrCorrupt, MaxRecordBytes)
	}
	newSize := size - window + int64(cut)
	if err := f.Truncate(newSize); err != nil {
		return 0, err
	}
	if !l.opts.NoSync {
		if err := f.Sync(); err != nil {
			return 0, err
		}
	}
	return size - newSize, nil
}
