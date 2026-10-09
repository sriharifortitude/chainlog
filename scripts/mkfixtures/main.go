// Command mkfixtures regenerates the logs in testdata/. It uses a fixed clock and
// a fixed demonstration key, so its output is byte-for-byte reproducible, and CI
// regenerates the files and fails if they differ from the committed ones. The
// private half of the demonstration key is never written to disk.
package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sriharifortitude/chainlog"
)

var events = []string{
	"alice signed in from 192.0.2.10",
	"alice exported report 42 (1,204 rows)",
	"bob changed role of carol from viewer to admin",
	"carol created API token 'ci-deploy'",
	"carol deleted project 'legacy-billing'",
	"bob disabled MFA for dave",
	"dave signed in from 198.51.100.7",
	"dave exported report 42 (1,204 rows)",
}

type fixedRand struct{}

func (fixedRand) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(i*7 + 3)
	}
	return len(p), nil
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "mkfixtures:", err)
		os.Exit(1)
	}
}

func writeLines(path string, lines []string) {
	must(os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644))
}

func main() {
	dir := "testdata"
	if len(os.Args) > 1 {
		dir = os.Args[1]
	}
	must(os.MkdirAll(dir, 0o755))
	path := filepath.Join(dir, "audit.log")
	_ = os.Remove(path)

	start := time.Date(2026, 10, 9, 8, 30, 0, 0, time.UTC)
	step := 0
	log := chainlog.Open(path, chainlog.Options{NoSync: true, Now: func() time.Time {
		step++
		return start.Add(time.Duration(step) * 7 * time.Minute)
	}})
	var entries []chainlog.Entry
	for _, e := range events {
		entry, err := log.Append(e)
		must(err)
		entries = append(entries, entry)
	}

	priv, pub, err := chainlog.GenerateKey(fixedRand{})
	must(err)
	for _, f := range []string{"pub.json", "head.json"} {
		_ = os.Remove(filepath.Join(dir, f))
	}
	must(chainlog.WriteJSON(filepath.Join(dir, "pub.json"), pub, 0o644))
	// The checkpoint pins entry 6; the log has two entries after it.
	cp, err := priv.Sign(entries[5], start.Add(50*time.Minute))
	must(err)
	must(chainlog.WriteJSON(filepath.Join(dir, "head.json"), cp, 0o644))

	raw, err := os.ReadFile(path)
	must(err)
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")

	// Someone edits the figure in entry 2.
	tampered := append([]string(nil), lines...)
	tampered[1] = strings.Replace(tampered[1], "1,204 rows", "12 rows", 1)
	writeLines(filepath.Join(dir, "tampered.log"), tampered)

	// Someone removes the last four entries; the rest is a perfectly valid log.
	writeLines(filepath.Join(dir, "truncated.log"), lines[:4])

	// Someone rewrites entries 6 onward, recomputes every hash, and leaves a chain that is
	// internally consistent: only the signed checkpoint can tell.
	rewritten := append([]string(nil), lines[:5]...)
	prev, err := chainlog.HashBytes(entries[4].Hash)
	must(err)
	for i := 5; i < len(entries); i++ {
		ts, err := time.Parse(time.RFC3339Nano, entries[i].Time)
		must(err)
		data := entries[i].Data
		if i == 5 {
			data = "bob re-enabled MFA for dave"
		}
		e, err := chainlog.NewEntry(entries[i].Seq, ts, data, prev)
		must(err)
		line, err := e.Marshal()
		must(err)
		rewritten = append(rewritten, string(line))
		prev, err = chainlog.HashBytes(e.Hash)
		must(err)
	}
	writeLines(filepath.Join(dir, "rewritten.log"), rewritten)

	// Make sure the generator never leaves a lock file behind.
	if _, err := os.Stat(path + ".lock"); err == nil {
		must(fmt.Errorf("lock file left behind"))
	}
	var b bytes.Buffer
	b.WriteString("fixtures written to " + dir)
	fmt.Println(b.String())
}
