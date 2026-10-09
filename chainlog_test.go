package chainlog_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sriharifortitude/chainlog"
)

// TestMain doubles as a helper process: with CHAINLOG_HELPER set it appends to a
// log and exits, which is how the multi-process test gets real concurrent writers.
func TestMain(m *testing.M) {
	if path := os.Getenv("CHAINLOG_HELPER"); path != "" {
		log := chainlog.Open(path, chainlog.Options{NoSync: true})
		for i := 0; i < 20; i++ {
			if _, err := log.Append(fmt.Sprintf("process %d entry %d", os.Getpid(), i)); err != nil {
				fmt.Fprintln(os.Stderr, "helper:", err)
				os.Exit(3)
			}
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

var epoch = time.Date(2026, 10, 9, 8, 0, 0, 0, time.UTC)

// clock returns a Now function that advances one second per call.
func clock() func() time.Time {
	var mu sync.Mutex
	t := epoch
	return func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		t = t.Add(time.Second)
		return t
	}
}

func newLog(t *testing.T, n int) (*chainlog.Log, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.log")
	log := chainlog.Open(path, chainlog.Options{NoSync: true, Now: clock()})
	for i := 1; i <= n; i++ {
		if _, err := log.Append(fmt.Sprintf("event %d", i)); err != nil {
			t.Fatal(err)
		}
	}
	return log, path
}

func lines(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

func write(t *testing.T, path string, ls []string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(strings.Join(ls, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func mustVerify(t *testing.T, path string, cp *chainlog.Checkpoint, pub ed25519.PublicKey) chainlog.Result {
	t.Helper()
	res, err := chainlog.Verify(path, cp, pub)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func keys(t *testing.T) (chainlog.PrivateKey, chainlog.PublicKey, ed25519.PublicKey) {
	t.Helper()
	priv, pubFile, err := chainlog.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := pubFile.Verifier()
	if err != nil {
		t.Fatal(err)
	}
	return priv, pubFile, pub
}

// ---- appending and reading back -------------------------------------------------

func TestEntriesChainFromGenesisAndVerify(t *testing.T) {
	log, path := newLog(t, 5)
	res := mustVerify(t, path, nil, nil)
	if !res.OK() || res.Entries != 5 || res.Head.Seq != 5 {
		t.Fatalf("%+v", res)
	}
	ls := lines(t, path)
	first, err := chainlog.ParseEntry([]byte(ls[0]))
	if err != nil {
		t.Fatal(err)
	}
	if first.Seq != 1 || first.Prev != strings.Repeat("0", 64) {
		t.Errorf("the first entry must follow the genesis hash: %+v", first)
	}
	head, ok, err := log.Head()
	if err != nil || !ok || head.Seq != 5 {
		t.Errorf("Head: %+v %v %v", head, ok, err)
	}
}

func TestAnEmptyOrMissingLogHasNoHead(t *testing.T) {
	log := chainlog.Open(filepath.Join(t.TempDir(), "none.log"), chainlog.Options{})
	if _, ok, err := log.Head(); ok || err != nil {
		t.Errorf("missing file: %v %v", ok, err)
	}
	empty := filepath.Join(t.TempDir(), "empty.log")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if res := mustVerify(t, empty, nil, nil); !res.OK() || res.Entries != 0 {
		t.Errorf("an empty log verifies as empty: %+v", res)
	}
	if _, err := chainlog.Verify(filepath.Join(t.TempDir(), "absent"), nil, nil); err == nil {
		t.Error("a missing file is an error, not an empty log")
	}
}

func TestPayloadsSurviveNewlinesQuotesAndUnicode(t *testing.T) {
	log, path := newLog(t, 0)
	payloads := []string{"line one\nline two\r\nthree", `she said "hi" \ and <b>&amp;</b>`, "snowman ☃ and separator   and emoji \U0001F600", "", "\x00 nul and \x1b[31m escape"}
	for _, p := range payloads {
		if _, err := log.Append(p); err != nil {
			t.Fatalf("%q: %v", p, err)
		}
	}
	if got := len(lines(t, path)); got != len(payloads) {
		t.Fatalf("each entry must be exactly one line: %d lines for %d entries", got, len(payloads))
	}
	if res := mustVerify(t, path, nil, nil); !res.OK() || res.Entries != uint64(len(payloads)) {
		t.Fatalf("%+v", res.Problem)
	}
	for i, ls := range lines(t, path) {
		e, err := chainlog.ParseEntry([]byte(ls))
		if err != nil || e.Data != payloads[i] {
			t.Errorf("entry %d: %q, %v", i+1, e.Data, err)
		}
	}
}

func TestPayloadLimitsAndEncoding(t *testing.T) {
	log, path := newLog(t, 0)
	if _, err := log.Append(strings.Repeat("x", chainlog.MaxDataBytes+1)); err == nil {
		t.Error("an oversized payload must be refused")
	}
	if _, err := log.Append("bad \xff\xfe bytes"); err == nil {
		t.Error("a payload that is not UTF-8 must be refused")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Error("a refused append must not create or change the file")
	}
	// The worst case for record length: every byte is escaped to two.
	if _, err := log.Append(strings.Repeat(`"`, chainlog.MaxDataBytes)); err != nil {
		t.Fatalf("a payload at the limit must be accepted: %v", err)
	}
	if _, err := log.Append("after the biggest record"); err != nil {
		t.Fatalf("appending after a maximum-size record: %v", err)
	}
	if res := mustVerify(t, path, nil, nil); !res.OK() || res.Entries != 2 {
		t.Fatalf("%+v", res.Problem)
	}
}

// ---- concurrency -----------------------------------------------------------------

func TestConcurrentAppendersInOneProcess(t *testing.T) {
	_, path := newLog(t, 0)
	var wg sync.WaitGroup
	// Separate Log values on one path behave like separate writers: only the lock file serialises them.
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			log := chainlog.Open(path, chainlog.Options{NoSync: true})
			for i := 0; i < 25; i++ {
				if _, err := log.Append(fmt.Sprintf("writer %d entry %d", w, i)); err != nil {
					t.Error(err)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	if res := mustVerify(t, path, nil, nil); !res.OK() || res.Entries != 200 {
		t.Fatalf("entries=%d problem=%+v", res.Entries, res.Problem)
	}
}

func TestConcurrentAppendersInSeparateProcesses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "multi.log")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var cmds []*exec.Cmd
	var outs []*bytes.Buffer
	for i := 0; i < 4; i++ {
		cmd := exec.Command(exe, "-test.run=^$")
		cmd.Env = append(os.Environ(), "CHAINLOG_HELPER="+path)
		out := &bytes.Buffer{}
		cmd.Stderr, cmd.Stdout = out, out
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		cmds, outs = append(cmds, cmd), append(outs, out)
	}
	for i, cmd := range cmds {
		if err := cmd.Wait(); err != nil {
			t.Fatalf("helper %d: %v\n%s", i, err, outs[i])
		}
	}
	if res := mustVerify(t, path, nil, nil); !res.OK() || res.Entries != 80 {
		t.Fatalf("entries=%d problem=%+v", res.Entries, res.Problem)
	}
}

func TestALockHeldByAnotherWriterTimesOutAndAStaleOneIsCleared(t *testing.T) {
	path := filepath.Join(t.TempDir(), "locked.log")
	lock := path + ".lock"
	if err := os.WriteFile(lock, []byte("9999"), 0o600); err != nil {
		t.Fatal(err)
	}
	log := chainlog.Open(path, chainlog.Options{NoSync: true, LockTimeout: 80 * time.Millisecond})
	if _, err := log.Append("blocked"); !errors.Is(err, chainlog.ErrLocked) {
		t.Fatalf("a fresh lock must block: %v", err)
	}
	old := time.Now().Add(-time.Minute)
	if err := os.Chtimes(lock, old, old); err != nil {
		t.Fatal(err)
	}
	if _, err := log.Append("after the crashed writer"); err != nil {
		t.Fatalf("a stale lock must be cleared: %v", err)
	}
	if _, err := os.Stat(lock); !errors.Is(err, os.ErrNotExist) {
		t.Error("the lock file must be removed after an append")
	}
}

// ---- tampering -------------------------------------------------------------------

func TestTamperingIsFoundAndNamed(t *testing.T) {
	cases := []struct {
		name   string
		edit   func([]string) []string
		kind   chainlog.Kind
		atSeq  uint64
		prefix uint64 // entries verified before the problem
	}{
		{"an entry's payload is edited", func(l []string) []string { l[4] = strings.Replace(l[4], "event 5", "event X", 1); return l }, chainlog.KindHash, 5, 4},
		{"an entry is deleted", func(l []string) []string { return append(l[:3], l[4:]...) }, chainlog.KindSeq, 4, 3},
		{"the first entry is deleted", func(l []string) []string { return l[1:] }, chainlog.KindSeq, 1, 0},
		{"two entries are swapped", func(l []string) []string { l[2], l[3] = l[3], l[2]; return l }, chainlog.KindSeq, 3, 2},
		{"an entry is repeated", func(l []string) []string { return append(l[:5], append([]string{l[4]}, l[5:]...)...) }, chainlog.KindSeq, 6, 5},
		{"a record gets extra whitespace", func(l []string) []string { l[2] = strings.Replace(l[2], `"seq":3`, `"seq": 3`, 1); return l }, chainlog.KindRecord, 3, 2},
		{"a record gets reordered keys", func(l []string) []string {
			e, _ := chainlog.ParseEntry([]byte(l[1]))
			l[1] = fmt.Sprintf(`{"hash":%q,"prev":%q,"data":%q,"time":%q,"seq":%d}`, e.Hash, e.Prev, e.Data, e.Time, e.Seq)
			return l
		}, chainlog.KindRecord, 2, 1},
		{"a record gains a field", func(l []string) []string { l[1] = strings.Replace(l[1], "}", `,"note":"x"}`, 1); return l }, chainlog.KindRecord, 2, 1},
		{"a line is garbage", func(l []string) []string { l[3] = "not json at all"; return l }, chainlog.KindRecord, 4, 3},
		{"a blank line is inserted", func(l []string) []string { return append(l[:2], append([]string{""}, l[2:]...)...) }, chainlog.KindRecord, 3, 2},
		{"a line ending is converted to CRLF", func(l []string) []string { l[2] += "\r"; return l }, chainlog.KindRecord, 3, 2},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, path := newLog(t, 8)
			write(t, path, c.edit(lines(t, path)))
			res := mustVerify(t, path, nil, nil)
			if res.OK() {
				t.Fatal("the tampering was not detected")
			}
			if res.Problem.Kind != c.kind || res.Problem.Seq != c.atSeq || res.Entries != c.prefix {
				t.Errorf("got %s at %d after %d entries (%s); want %s at %d after %d", res.Problem.Kind, res.Problem.Seq, res.Entries, res.Problem.Message, c.kind, c.atSeq, c.prefix)
			}
		})
	}
}

// rechain rewrites entries from index i on with new payloads and a recomputed chain,
// which is what an attacker who edits a log and fixes the hashes up would do.
func rechain(t *testing.T, path string, from int, payload func(old string) string) {
	t.Helper()
	ls := lines(t, path)
	prev := chainlog.Genesis
	if from > 0 {
		e, err := chainlog.ParseEntry([]byte(ls[from-1]))
		if err != nil {
			t.Fatal(err)
		}
		if prev, err = chainlog.HashBytes(e.Hash); err != nil {
			t.Fatal(err)
		}
	}
	for i := from; i < len(ls); i++ {
		old, err := chainlog.ParseEntry([]byte(ls[i]))
		if err != nil {
			t.Fatal(err)
		}
		ts, _ := time.Parse(time.RFC3339Nano, old.Time)
		e, err := chainlog.NewEntry(old.Seq, ts, payload(old.Data), prev)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := e.Marshal()
		ls[i] = string(b)
		if prev, err = chainlog.HashBytes(e.Hash); err != nil {
			t.Fatal(err)
		}
	}
	write(t, path, ls)
}

func TestEditingOneEntryAndFixingItsHashBreaksTheNextLink(t *testing.T) {
	_, path := newLog(t, 6)
	ls := lines(t, path)
	e, _ := chainlog.ParseEntry([]byte(ls[2]))
	prev, _ := chainlog.HashBytes(e.Prev)
	ts, _ := time.Parse(time.RFC3339Nano, e.Time)
	forged, _ := chainlog.NewEntry(3, ts, "forged", prev)
	b, _ := forged.Marshal()
	ls[2] = string(b)
	write(t, path, ls)
	res := mustVerify(t, path, nil, nil)
	if res.OK() || res.Problem.Kind != chainlog.KindPrev || res.Problem.Seq != 4 {
		t.Fatalf("%+v", res.Problem)
	}
}

// The limit of a hash chain on its own, stated as a test so it cannot be forgotten:
// someone who rewrites the tail and recomputes every hash produces a log that verifies.
func TestRewritingTheWholeTailPassesWithoutACheckpointAndFailsWithOne(t *testing.T) {
	log, path := newLog(t, 6)
	priv, _, pub := keys(t)
	head, _, _ := log.Head()
	cp, err := priv.Sign(head, epoch)
	if err != nil {
		t.Fatal(err)
	}

	rechain(t, path, 2, func(old string) string { return strings.ToUpper(old) })

	if res := mustVerify(t, path, nil, nil); !res.OK() {
		t.Fatalf("a fully recomputed chain is internally consistent, so it verifies alone: %+v", res.Problem)
	}
	res := mustVerify(t, path, &cp, pub)
	if res.OK() || res.Problem.Kind != chainlog.KindRewritten || res.Problem.Seq != 6 {
		t.Fatalf("a signed checkpoint must catch the rewrite: %+v", res.Problem)
	}
}

func TestTruncationIsInvisibleWithoutACheckpointAndCaughtWithOne(t *testing.T) {
	log, path := newLog(t, 8)
	priv, _, pub := keys(t)
	head, _, _ := log.Head()
	cp, _ := priv.Sign(head, epoch)

	write(t, path, lines(t, path)[:5])

	if res := mustVerify(t, path, nil, nil); !res.OK() || res.Entries != 5 {
		t.Fatalf("a shortened log is a valid log: %+v", res.Problem)
	}
	res := mustVerify(t, path, &cp, pub)
	if res.OK() || res.Problem.Kind != chainlog.KindTruncated {
		t.Fatalf("%+v", res.Problem)
	}
	if !strings.Contains(res.Problem.Message, "3 entries were removed") {
		t.Errorf("the message should say how many: %s", res.Problem.Message)
	}
}

func TestACheckpointOlderThanTheLogIsFineAndSaysHowFarAhead(t *testing.T) {
	log, path := newLog(t, 4)
	priv, _, pub := keys(t)
	head, _, _ := log.Head()
	cp, _ := priv.Sign(head, epoch)
	for i := 0; i < 3; i++ {
		if _, err := log.Append("later"); err != nil {
			t.Fatal(err)
		}
	}
	res := mustVerify(t, path, &cp, pub)
	if !res.OK() || !res.CheckpointOK || res.Ahead != 3 || res.Entries != 7 {
		t.Fatalf("%+v %+v", res, res.Problem)
	}
}

func TestTamperingBeforeAnOlderCheckpointIsStillCaught(t *testing.T) {
	log, path := newLog(t, 6)
	priv, _, pub := keys(t)
	head, _, _ := log.Head()
	cp, _ := priv.Sign(head, epoch)
	log.Append("after the checkpoint")
	rechain(t, path, 1, func(old string) string { return old + "!" })
	res := mustVerify(t, path, &cp, pub)
	if res.OK() || res.Problem.Kind != chainlog.KindRewritten {
		t.Fatalf("%+v", res.Problem)
	}
}

func TestBadTimestampsAndBackwardsClocks(t *testing.T) {
	_, path := newLog(t, 3)
	ls := lines(t, path)
	e, _ := chainlog.ParseEntry([]byte(ls[1]))
	prev, _ := chainlog.HashBytes(e.Prev)
	bad := chainlog.Entry{Seq: 2, Time: "yesterday", Data: "x", Prev: e.Prev}
	sum := chainlog.Hash(2, bad.Time, bad.Data, prev)
	bad.Hash = fmt.Sprintf("%x", sum[:])
	b, _ := bad.Marshal()
	ls[1] = string(b)
	write(t, path, ls)
	if res := mustVerify(t, path, nil, nil); res.OK() || res.Problem.Kind != chainlog.KindTime {
		t.Fatalf("%+v", res.Problem)
	}

	// A clock that steps back is a warning, not a failure: it proves nothing about tampering.
	log := chainlog.Open(filepath.Join(t.TempDir(), "clock.log"), chainlog.Options{NoSync: true})
	times := []time.Time{epoch.Add(time.Hour), epoch}
	for i, at := range times {
		at := at
		log = chainlog.Open(log.Path(), chainlog.Options{NoSync: true, Now: func() time.Time { return at }})
		if _, err := log.Append(fmt.Sprint(i)); err != nil {
			t.Fatal(err)
		}
	}
	res := mustVerify(t, log.Path(), nil, nil)
	if !res.OK() || len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "clock went backwards") {
		t.Fatalf("%+v %v", res.Problem, res.Warnings)
	}
}

func TestARecordLongerThanTheLimitIsAProblemNotAnAllocation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "huge.log")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(strings.Repeat("a", chainlog.MaxRecordBytes*3))
	f.Close()
	res := mustVerify(t, path, nil, nil)
	if res.OK() || res.Problem.Kind != chainlog.KindRecord {
		t.Fatalf("%+v", res.Problem)
	}
}

// ---- crashes ---------------------------------------------------------------------

func TestATornTailIsReportedRefusedForAppendAndRepairable(t *testing.T) {
	log, path := newLog(t, 4)
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"seq":5,"time":"2026-10-09T08:`) // a write that died midway
	f.Close()

	res := mustVerify(t, path, nil, nil)
	if res.OK() || res.Problem.Kind != chainlog.KindTornTail || res.Entries != 4 {
		t.Fatalf("%+v", res.Problem)
	}
	if _, err := log.Append("buried"); !errors.Is(err, chainlog.ErrTornTail) {
		t.Fatalf("appending would bury the damage: %v", err)
	}
	removed, err := log.Repair()
	if err != nil || removed == 0 {
		t.Fatalf("repair: %d %v", removed, err)
	}
	if res := mustVerify(t, path, nil, nil); !res.OK() || res.Entries != 4 {
		t.Fatalf("%+v", res.Problem)
	}
	if _, err := log.Append("after repair"); err != nil {
		t.Fatal(err)
	}
	if removed, err := log.Repair(); err != nil || removed != 0 {
		t.Errorf("repairing a healthy log must change nothing: %d %v", removed, err)
	}
}

func TestRepairDoesNotTouchDamagedCompleteRecords(t *testing.T) {
	log, path := newLog(t, 4)
	ls := lines(t, path)
	ls[1] = strings.Replace(ls[1], "event 2", "event Z", 1)
	write(t, path, ls)
	before, _ := os.ReadFile(path)
	if removed, err := log.Repair(); err != nil || removed != 0 {
		t.Fatalf("%d %v", removed, err)
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Error("repair must never alter a log whose complete records are damaged: that is evidence")
	}
}

func TestAppendRefusesToBuildOnACorruptNewestRecord(t *testing.T) {
	log, path := newLog(t, 3)
	ls := lines(t, path)
	ls[2] = strings.Replace(ls[2], "event 3", "event 9", 1)
	write(t, path, ls)
	if _, err := log.Append("x"); !errors.Is(err, chainlog.ErrCorrupt) {
		t.Fatalf("%v", err)
	}
}

// ---- checkpoints and keys ---------------------------------------------------------

func TestCheckpointsVerifyOnlyWithTheRightKeyAndUntouched(t *testing.T) {
	log, _ := newLog(t, 3)
	head, _, _ := log.Head()
	priv, pubFile, pub := keys(t)
	cp, err := priv.Sign(head, epoch)
	if err != nil {
		t.Fatal(err)
	}
	if err := cp.Verify(pub); err != nil {
		t.Fatal(err)
	}
	if pubFile.KeyID != cp.KeyID {
		t.Error("the checkpoint must name its key")
	}
	_, _, other := keys(t)
	if err := cp.Verify(other); err == nil {
		t.Error("a different key must not verify")
	}
	for name, edit := range map[string]func(*chainlog.Checkpoint){
		"seq":  func(c *chainlog.Checkpoint) { c.Seq++ },
		"hash": func(c *chainlog.Checkpoint) { c.Hash = strings.Repeat("a", 64) },
		"time": func(c *chainlog.Checkpoint) { c.Time = "2030-01-01T00:00:00Z" },
		"sig":  func(c *chainlog.Checkpoint) { c.Sig = "AAAA" },
	} {
		forged := cp
		edit(&forged)
		if err := forged.Verify(pub); err == nil {
			t.Errorf("a checkpoint with an edited %s must not verify", name)
		}
	}
}

func TestVerifyReportsABadCheckpointSignatureAsAProblem(t *testing.T) {
	log, path := newLog(t, 3)
	head, _, _ := log.Head()
	priv, _, _ := keys(t)
	_, _, wrong := keys(t)
	cp, _ := priv.Sign(head, epoch)
	res := mustVerify(t, path, &cp, wrong)
	if res.OK() || res.Problem.Kind != chainlog.KindSignature {
		t.Fatalf("%+v", res.Problem)
	}
}

func TestKeyFilesAreCheckedAgainstTheirOwnID(t *testing.T) {
	priv, pubFile, _ := keys(t)
	badPub := pubFile
	badPub.KeyID = "0000000000000000"
	if _, err := badPub.Verifier(); err == nil {
		t.Error("a public key file whose ID is not its key's ID must be rejected")
	}
	badPriv := priv
	badPriv.KeyID = "0000000000000000"
	if _, err := badPriv.Sign(chainlog.Entry{Seq: 1, Hash: strings.Repeat("a", 64)}, epoch); err == nil {
		t.Error("a private key file whose ID is not its seed's ID must be rejected")
	}
	for _, bad := range []chainlog.PublicKey{{Version: 2, KeyID: pubFile.KeyID, Public: pubFile.Public}, {Version: 1, KeyID: pubFile.KeyID, Public: "!!"}} {
		if _, err := bad.Verifier(); err == nil {
			t.Errorf("%+v", bad)
		}
	}
}

func TestJSONFilesAreNeverOverwrittenAndReadStrictly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "k.json")
	priv, _, _ := keys(t)
	if err := chainlog.WriteJSON(path, priv, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := chainlog.WriteJSON(path, priv, 0o600); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("must refuse to overwrite: %v", err)
	}
	var back chainlog.PrivateKey
	if err := chainlog.ReadJSON(path, &back); err != nil || back != priv {
		t.Errorf("%v", err)
	}
	if err := os.WriteFile(path+"2", []byte(`{"version":1,"key_id":"x","seed":"y","extra":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := chainlog.ReadJSON(path+"2", &back); err == nil {
		t.Error("an unknown field must be an error")
	}
	if err := os.WriteFile(path+"3", bytes.Repeat([]byte(" "), 70*1024), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := chainlog.ReadJSON(path+"3", &back); err == nil {
		t.Error("an oversized file must be refused")
	}
}

// ---- entries ---------------------------------------------------------------------

func TestHashIsStableAndEveryFieldMatters(t *testing.T) {
	prev := chainlog.Hash(0, "", "", chainlog.Genesis)
	base := chainlog.Hash(7, "2026-10-09T08:00:00Z", "payload", prev)
	// A known answer, so an accidental change to the encoding cannot pass silently. This value was also
	// produced by an independent implementation (a few lines of Python following docs/FORMAT.md).
	first := chainlog.Hash(1, "2026-10-09T08:00:00Z", "first", chainlog.Genesis)
	if got := fmt.Sprintf("%x", first[:]); got != "35089c76f467d63dd3f34b18fd16a3fe3da0fde7d2712a1143aadde84fc9674b" {
		t.Errorf("the hash encoding changed: %s", got)
	}
	for name, other := range map[string][32]byte{
		"seq":  chainlog.Hash(8, "2026-10-09T08:00:00Z", "payload", prev),
		"time": chainlog.Hash(7, "2026-10-09T08:00:01Z", "payload", prev),
		"data": chainlog.Hash(7, "2026-10-09T08:00:00Z", "payloaD", prev),
		"prev": chainlog.Hash(7, "2026-10-09T08:00:00Z", "payload", chainlog.Genesis),
	} {
		if other == base {
			t.Errorf("changing %s did not change the hash", name)
		}
	}
	// Field boundaries are length-prefixed, so moving a byte between fields changes the hash.
	if chainlog.Hash(1, "ab", "c", prev) == chainlog.Hash(1, "a", "bc", prev) {
		t.Error("ambiguous field boundaries")
	}
}

func FuzzParseEntry(f *testing.F) {
	_, path := func() (*chainlog.Log, string) {
		p := filepath.Join(f.TempDir(), "seed.log")
		l := chainlog.Open(p, chainlog.Options{NoSync: true, Now: clock()})
		l.Append("seed")
		return l, p
	}()
	b, _ := os.ReadFile(path)
	f.Add(bytes.TrimSuffix(b, []byte("\n")))
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"seq":1`))
	f.Fuzz(func(t *testing.T, line []byte) {
		e, err := chainlog.ParseEntry(line)
		if err != nil {
			return
		}
		again, err := e.Marshal()
		if err != nil || !bytes.Equal(again, line) {
			t.Fatalf("an accepted record must be its own canonical form: %q vs %q (%v)", line, again, err)
		}
	})
}

func FuzzVerify(f *testing.F) {
	f.Add([]byte("garbage\n"))
	f.Add([]byte(""))
	f.Add([]byte("{\"seq\":1}"))
	f.Fuzz(func(t *testing.T, data []byte) {
		path := filepath.Join(t.TempDir(), "fuzz.log")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Skip()
		}
		res, err := chainlog.Verify(path, nil, nil)
		if err != nil {
			return
		}
		if res.OK() && len(bytes.TrimSpace(data)) > 0 && res.Entries == 0 {
			t.Fatalf("non-empty input verified as empty: %q", data)
		}
	})
}
