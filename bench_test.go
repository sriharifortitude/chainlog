package chainlog_test

import (
	"bufio"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sriharifortitude/chainlog"
)

// seed writes n valid entries straight to the file, much faster than n Appends,
// so a benchmark can start from a log of a given length.
func seed(b *testing.B, n int) string {
	b.Helper()
	path := filepath.Join(b.TempDir(), "seeded.log")
	f, err := os.Create(path)
	if err != nil {
		b.Fatal(err)
	}
	w := bufio.NewWriter(f)
	prev := chainlog.Genesis
	at := time.Date(2026, 10, 9, 8, 0, 0, 0, time.UTC)
	for i := 1; i <= n; i++ {
		e, err := chainlog.NewEntry(uint64(i), at, "a typical audit event of about sixty bytes, user=alice", prev)
		if err != nil {
			b.Fatal(err)
		}
		line, _ := e.Marshal()
		w.Write(line)
		w.WriteByte('\n')
		if prev, err = chainlog.HashBytes(e.Hash); err != nil {
			b.Fatal(err)
		}
	}
	if err := w.Flush(); err != nil {
		b.Fatal(err)
	}
	f.Close()
	return path
}

func benchAppend(b *testing.B, entries int) {
	log := chainlog.Open(seed(b, entries), chainlog.Options{NoSync: true})
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := log.Append("a typical audit event of about sixty bytes, user=alice"); err != nil {
			b.Fatal(err)
		}
	}
}

// Appending reads only the end of the file, so the cost should not grow with the log.
func BenchmarkAppendTo100EntryLog(b *testing.B)    { benchAppend(b, 100) }
func BenchmarkAppendTo200000EntryLog(b *testing.B) { benchAppend(b, 200_000) }

func BenchmarkVerify100000Entries(b *testing.B) {
	path := seed(b, 100_000)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, err := chainlog.Verify(path, nil, nil)
		if err != nil || !res.OK() {
			b.Fatal(err, res.Problem)
		}
	}
}
