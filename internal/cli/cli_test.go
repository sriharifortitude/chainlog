package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sriharifortitude/chainlog"
)

type result struct {
	code        int
	out, errOut string
}

// repeating is a deterministic "random" source: key generation reads 32 bytes from it.
type repeating byte

func (r repeating) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(r) + byte(i)
	}
	return len(p), nil
}

func exec(t *testing.T, stdin string, args ...string) result {
	t.Helper()
	var out, errOut bytes.Buffer
	tick := time.Date(2026, 10, 9, 8, 0, 0, 0, time.UTC)
	code := Run(args, Env{
		Stdin:  strings.NewReader(stdin),
		Stdout: &out,
		Stderr: &errOut,
		Now:    func() time.Time { tick = tick.Add(time.Second); return tick },
		Rand:   repeating(7),
	})
	return result{code, strings.ReplaceAll(out.String(), "\r\n", "\n"), errOut.String()}
}

type fixture struct {
	dir, log, key, pub, head string
}

func newFixture(t *testing.T) fixture {
	d := t.TempDir()
	return fixture{d, filepath.Join(d, "audit.log"), filepath.Join(d, "key.json"), filepath.Join(d, "pub.json"), filepath.Join(d, "head.json")}
}

func TestKeygenWritesAKeyPairAndNeverOverwrites(t *testing.T) {
	f := newFixture(t)
	r := exec(t, "", "keygen", "--key", f.key, "--pub", f.pub)
	if r.code != 0 || !strings.Contains(r.out, "private key in "+f.key) {
		t.Fatalf("%+v", r)
	}
	if info, err := os.Stat(f.key); err != nil || (os.PathSeparator == '/' && info.Mode().Perm() != 0o600) {
		t.Errorf("the private key must be written owner-only: %v %v", info, err)
	}
	before, _ := os.ReadFile(f.key)
	again := exec(t, "", "keygen", "--key", f.key, "--pub", f.pub)
	if again.code != 2 || !strings.Contains(again.errOut, "already exists") {
		t.Fatalf("%+v", again)
	}
	after, _ := os.ReadFile(f.key)
	if !bytes.Equal(before, after) {
		t.Error("an existing key must never be replaced")
	}
	if r := exec(t, "", "keygen", "--key", f.key); r.code != 2 {
		t.Errorf("keygen without --pub: %+v", r)
	}
}

func TestAppendFromMessageStdinAndLines(t *testing.T) {
	f := newFixture(t)
	if r := exec(t, "", "append", f.log, "user alice logged in"); r.code != 0 || !strings.HasPrefix(r.out, "#1 ") {
		t.Fatalf("%+v", r)
	}
	if r := exec(t, "multi\nline body\n", "append", f.log); r.code != 0 || !strings.HasPrefix(r.out, "#2 ") {
		t.Fatalf("%+v", r)
	}
	r := exec(t, "one\ntwo\r\n\nthree\n", "append", f.log, "--lines")
	if r.code != 0 || strings.Count(r.out, "\n") != 4 {
		t.Fatalf("every line, including the blank one, is an entry: %+v", r)
	}
	show := exec(t, "", "show", f.log)
	if !strings.Contains(show.out, "#1 ") || !strings.Contains(show.out, "#6 ") {
		t.Errorf("%s", show.out)
	}
	if v := exec(t, "", "verify", f.log); v.code != 0 || !strings.Contains(v.out, "OK: 6 entries") {
		t.Fatalf("%+v", v)
	}
}

func TestAppendArgumentErrors(t *testing.T) {
	f := newFixture(t)
	for _, args := range [][]string{
		{"append"},
		{"append", f.log, "a", "b"},
		{"append", f.log, "a", "--lines"},
	} {
		if r := exec(t, "", args...); r.code != 2 || !strings.Contains(r.errOut, "usage: chainlog") {
			t.Errorf("%v: %+v", args, r)
		}
	}
	if r := exec(t, "", "append", f.log, "--lines"); r.code != 2 {
		t.Errorf("--lines with empty stdin appends nothing, which is an error: %+v", r)
	}
	if r := exec(t, strings.Repeat("x", chainlog.MaxDataBytes+10), "append", f.log); r.code != 2 {
		t.Errorf("an oversized payload from stdin must be refused: %+v", r)
	}
}

func TestVerifyDetectsTamperingAndExitsOne(t *testing.T) {
	f := newFixture(t)
	for _, m := range []string{"first", "second", "third"} {
		exec(t, "", "append", f.log, m)
	}
	b, _ := os.ReadFile(f.log)
	if err := os.WriteFile(f.log, bytes.Replace(b, []byte("second"), []byte("SECOND"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	r := exec(t, "", "verify", f.log)
	if r.code != 1 || !strings.Contains(r.out, "FAILED: entry 2 was altered") || !strings.Contains(r.out, "1 entries verified") {
		t.Fatalf("%+v", r)
	}
}

func TestCheckpointsDetectTruncationAndTheCLIExplainsTheirAbsence(t *testing.T) {
	f := newFixture(t)
	exec(t, "", "keygen", "--key", f.key, "--pub", f.pub)
	for _, m := range []string{"a", "b", "c", "d"} {
		exec(t, "", "append", f.log, m)
	}
	plain := exec(t, "", "verify", f.log)
	if !strings.Contains(plain.out, "removal or rewriting of the end of the log would not be noticed") {
		t.Errorf("verify without a checkpoint should say what it cannot see: %s", plain.out)
	}
	cp := exec(t, "", "checkpoint", f.log, "--key", f.key, "--out", f.head)
	if cp.code != 0 || !strings.Contains(cp.out, "somewhere the log's writer cannot change") {
		t.Fatalf("%+v", cp)
	}
	exec(t, "", "append", f.log, "e")
	ok := exec(t, "", "verify", f.log, "--head", f.head, "--pub", f.pub)
	if ok.code != 0 || !strings.Contains(ok.out, "matches; the log is 1 entries ahead") {
		t.Fatalf("%+v", ok)
	}

	b, _ := os.ReadFile(f.log)
	ls := strings.SplitAfter(string(b), "\n")
	if err := os.WriteFile(f.log, []byte(strings.Join(ls[:2], "")), 0o600); err != nil {
		t.Fatal(err)
	}
	cut := exec(t, "", "verify", f.log, "--head", f.head, "--pub", f.pub)
	if cut.code != 1 || !strings.Contains(cut.out, "2 entries were removed") {
		t.Fatalf("%+v", cut)
	}
}

func TestCheckpointToStdoutIsValidJSON(t *testing.T) {
	f := newFixture(t)
	exec(t, "", "keygen", "--key", f.key, "--pub", f.pub)
	exec(t, "", "append", f.log, "x")
	r := exec(t, "", "checkpoint", f.log, "--key", f.key)
	var cp chainlog.Checkpoint
	if r.code != 0 || json.Unmarshal([]byte(r.out), &cp) != nil || cp.Seq != 1 {
		t.Fatalf("%+v", r)
	}
}

func TestCheckpointRefusesToSignALogThatDoesNotVerify(t *testing.T) {
	f := newFixture(t)
	exec(t, "", "keygen", "--key", f.key, "--pub", f.pub)
	exec(t, "", "append", f.log, "good")
	exec(t, "", "append", f.log, "evil")
	b, _ := os.ReadFile(f.log)
	os.WriteFile(f.log, bytes.Replace(b, []byte("good"), []byte("GOOD"), 1), 0o600)
	r := exec(t, "", "checkpoint", f.log, "--key", f.key, "--out", f.head)
	if r.code != 1 || !strings.Contains(r.out, "refusing to sign") {
		t.Fatalf("%+v", r)
	}
	if _, err := os.Stat(f.head); err == nil {
		t.Error("no checkpoint may be written for a tampered log")
	}
	if r := exec(t, "", "checkpoint", filepath.Join(f.dir, "empty.log"), "--key", f.key); r.code != 2 {
		t.Errorf("a missing log has nothing to sign: %+v", r)
	}
}

func TestVerifyNeedsHeadAndPubTogether(t *testing.T) {
	f := newFixture(t)
	exec(t, "", "append", f.log, "x")
	if r := exec(t, "", "verify", f.log, "--head", f.head); r.code != 2 || !strings.Contains(r.errOut, "go together") {
		t.Errorf("%+v", r)
	}
	if r := exec(t, "", "verify", f.log, "--head", f.head, "--pub", f.pub); r.code != 2 {
		t.Errorf("unreadable key files are an error: %+v", r)
	}
}

func TestAWrongKeyIsReportedAsAFailedVerification(t *testing.T) {
	f := newFixture(t)
	exec(t, "", "keygen", "--key", f.key, "--pub", f.pub)
	exec(t, "", "append", f.log, "x")
	exec(t, "", "checkpoint", f.log, "--key", f.key, "--out", f.head)
	otherPub := filepath.Join(f.dir, "other.json")
	var env = Env{Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}, Now: time.Now, Rand: repeating(99)}
	if code := Run([]string{"keygen", "--key", filepath.Join(f.dir, "other-key.json"), "--pub", otherPub}, env); code != 0 {
		t.Fatal(code)
	}
	r := exec(t, "", "verify", f.log, "--head", f.head, "--pub", otherPub)
	if r.code != 1 || !strings.Contains(r.out, "signed by key") {
		t.Fatalf("%+v", r)
	}
}

func TestShowRangeAndErrors(t *testing.T) {
	f := newFixture(t)
	for _, m := range []string{"a", "b", "c", "d", "e"} {
		exec(t, "", "append", f.log, m)
	}
	r := exec(t, "", "show", f.log, "--from", "2", "--count", "2")
	if r.code != 0 || strings.Count(r.out, "\n") != 2 || !strings.Contains(r.out, "#2 ") || !strings.Contains(r.out, "#3 ") {
		t.Fatalf("%+v", r)
	}
	for _, args := range [][]string{{"show", f.log, "--from", "0"}, {"show", f.log, "--count", "x"}, {"show"}} {
		if r := exec(t, "", args...); r.code != 2 {
			t.Errorf("%v: %+v", args, r)
		}
	}
	if r := exec(t, "", "show", filepath.Join(f.dir, "none.log")); r.code != 2 {
		t.Errorf("%+v", r)
	}
}

func TestRepairNeedsConfirmationAndOnlyRemovesTheTornTail(t *testing.T) {
	f := newFixture(t)
	exec(t, "", "append", f.log, "one")
	exec(t, "", "append", f.log, "two")
	file, _ := os.OpenFile(f.log, os.O_APPEND|os.O_WRONLY, 0)
	file.WriteString(`{"seq":3,"time"`)
	file.Close()

	if v := exec(t, "", "verify", f.log); v.code != 1 || !strings.Contains(v.out, "incomplete record") {
		t.Fatalf("%+v", v)
	}
	if r := exec(t, "", "repair", f.log); r.code != 2 || !strings.Contains(r.errOut, "--yes") {
		t.Fatalf("repair must ask for confirmation: %+v", r)
	}
	if r := exec(t, "", "repair", f.log, "--yes"); r.code != 0 || !strings.Contains(r.out, "removed") {
		t.Fatalf("%+v", r)
	}
	if v := exec(t, "", "verify", f.log); v.code != 0 || !strings.Contains(v.out, "OK: 2 entries") {
		t.Fatalf("%+v", v)
	}
	if r := exec(t, "", "repair", f.log, "--yes"); !strings.Contains(r.out, "nothing to repair") {
		t.Errorf("%+v", r)
	}
}

func TestAnEmptyLogVerifiesAsEmpty(t *testing.T) {
	f := newFixture(t)
	os.WriteFile(f.log, nil, 0o600)
	if r := exec(t, "", "verify", f.log); r.code != 0 || !strings.Contains(r.out, "the log is empty") {
		t.Errorf("%+v", r)
	}
}

func TestUsageErrorsExitTwo(t *testing.T) {
	for _, args := range [][]string{{}, {"nope"}, {"verify"}, {"verify", "x", "--bogus"}, {"append", "x", "--head"}} {
		if r := exec(t, "", args...); r.code != 2 || !strings.Contains(r.errOut, "usage: chainlog") {
			t.Errorf("%v: %+v", args, r)
		}
	}
	if r := exec(t, "", "help"); r.code != 0 || !strings.Contains(r.out, "usage: chainlog") {
		t.Errorf("%+v", r)
	}
}

func TestARewrittenChainIsDescribedAsConsistentButContradictingTheCheckpoint(t *testing.T) {
	// The rewritten fixture is internally consistent for all 8 entries; only the signed checkpoint disagrees.
	r := exec(t, "", "verify", filepath.Join("..", "..", "testdata", "rewritten.log"),
		"--head", filepath.Join("..", "..", "testdata", "head.json"), "--pub", filepath.Join("..", "..", "testdata", "pub.json"))
	if r.code != 1 || !strings.Contains(r.out, "history was rewritten") || !strings.Contains(r.out, "the chain is consistent for all 8 entries") {
		t.Fatalf("%+v", r)
	}
	if strings.Contains(r.out, "verified before the problem") {
		t.Errorf("that wording is wrong when the chain held: %s", r.out)
	}
}
