// Package cli is the command line of chainlog, written so tests can call Run
// with their own stdin, clock and source of randomness.
package cli

import (
	"bufio"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/sriharifortitude/chainlog"
)

const usage = `usage: chainlog keygen --key FILE --pub FILE
       chainlog append LOG [MESSAGE] [--lines]
       chainlog verify LOG [--head FILE --pub FILE]
       chainlog checkpoint LOG --key FILE [--out FILE]
       chainlog show LOG [--from N] [--count N]
       chainlog repair LOG --yes

  keygen      make an Ed25519 key pair for signing checkpoints (never overwrites a file)
  append      add an entry: MESSAGE, or standard input (one entry, or one per line with --lines)
  verify      check every link of the chain; with --head and --pub, also check a signed
              checkpoint, which detects truncation and rewrites the chain alone cannot
  checkpoint  sign the log's newest entry; store the result somewhere the log's writer cannot reach
  show        print entries
  repair      remove an incomplete final record left by a crash; it touches nothing else

exit codes: 0 ok, 1 the log failed verification, 2 usage error or an unreadable file`

// Env is what Run needs from its surroundings.
type Env struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	Now    func() time.Time
	Rand   io.Reader
}

type usageError string

func (u usageError) Error() string { return string(u) }

// Run executes one command and returns the process exit code.
func Run(args []string, env Env) int {
	code, err := run(args, env)
	if err != nil {
		var u usageError
		if errors.As(err, &u) {
			fmt.Fprintf(env.Stderr, "chainlog: %s\n\n%s\n", err, usage)
		} else {
			fmt.Fprintf(env.Stderr, "chainlog: %s\n", err)
		}
		return 2
	}
	return code
}

// flags is a tiny parser: --name VALUE, --name=VALUE, boolean flags, and positionals.
type flags struct {
	values map[string]string
	bools  map[string]bool
	args   []string
}

func parseFlags(args []string, valued, boolean []string) (*flags, error) {
	f := &flags{values: map[string]string{}, bools: map[string]bool{}}
	isIn := func(list []string, s string) bool {
		for _, x := range list {
			if x == s {
				return true
			}
		}
		return false
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "--") {
			f.args = append(f.args, a)
			continue
		}
		name, value, hasValue := strings.Cut(strings.TrimPrefix(a, "--"), "=")
		switch {
		case isIn(boolean, name):
			f.bools[name] = true
		case isIn(valued, name):
			if !hasValue {
				if i+1 >= len(args) {
					return nil, usageError("--" + name + " needs a value")
				}
				i++
				value = args[i]
			}
			f.values[name] = value
		default:
			return nil, usageError("unknown option " + a)
		}
	}
	return f, nil
}

func run(args []string, env Env) (int, error) {
	if len(args) == 0 {
		return 0, usageError("no command given")
	}
	switch args[0] {
	case "keygen":
		return keygen(args[1:], env)
	case "append":
		return appendCmd(args[1:], env)
	case "verify":
		return verify(args[1:], env)
	case "checkpoint":
		return checkpoint(args[1:], env)
	case "show":
		return show(args[1:], env)
	case "repair":
		return repair(args[1:], env)
	case "-h", "--help", "help":
		fmt.Fprintln(env.Stdout, usage)
		return 0, nil
	}
	return 0, usageError(fmt.Sprintf("unknown command %q", args[0]))
}

func oneLog(f *flags) (string, error) {
	if len(f.args) < 1 {
		return "", usageError("no log file given")
	}
	return f.args[0], nil
}

func keygen(args []string, env Env) (int, error) {
	f, err := parseFlags(args, []string{"key", "pub"}, nil)
	if err != nil {
		return 0, err
	}
	if f.values["key"] == "" || f.values["pub"] == "" || len(f.args) > 0 {
		return 0, usageError("keygen needs --key FILE and --pub FILE")
	}
	priv, pub, err := chainlog.GenerateKey(env.Rand)
	if err != nil {
		return 0, err
	}
	// Write the public file first: if either exists we have created nothing secret yet.
	if err := chainlog.WriteJSON(f.values["pub"], pub, 0o644); err != nil {
		return 0, err
	}
	if err := chainlog.WriteJSON(f.values["key"], priv, 0o600); err != nil {
		return 0, err
	}
	fmt.Fprintf(env.Stdout, "key %s: private key in %s (keep it away from the log's writer), public key in %s\n", priv.KeyID, f.values["key"], f.values["pub"])
	return 0, nil
}

func appendCmd(args []string, env Env) (int, error) {
	f, err := parseFlags(args, nil, []string{"lines"})
	if err != nil {
		return 0, err
	}
	path, err := oneLog(f)
	if err != nil {
		return 0, err
	}
	log := chainlog.Open(path, chainlog.Options{Now: env.Now})

	var messages []string
	switch {
	case len(f.args) > 2:
		return 0, usageError("give one MESSAGE, quoted, or none to read standard input")
	case len(f.args) == 2:
		if f.bools["lines"] {
			return 0, usageError("--lines reads standard input; it does not take a MESSAGE")
		}
		messages = []string{f.args[1]}
	case f.bools["lines"]:
		sc := bufio.NewScanner(env.Stdin)
		sc.Buffer(make([]byte, 0, 64*1024), chainlog.MaxDataBytes+1)
		for sc.Scan() {
			messages = append(messages, strings.TrimSuffix(sc.Text(), "\r"))
		}
		if err := sc.Err(); err != nil {
			return 0, fmt.Errorf("reading standard input: %w", err)
		}
	default:
		data, err := io.ReadAll(io.LimitReader(env.Stdin, chainlog.MaxDataBytes+1))
		if err != nil {
			return 0, fmt.Errorf("reading standard input: %w", err)
		}
		messages = []string{strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")}
	}
	if len(messages) == 0 {
		return 0, usageError("nothing to append")
	}
	for _, m := range messages {
		e, err := log.Append(m)
		if err != nil {
			return 0, err
		}
		fmt.Fprintf(env.Stdout, "#%d %s\n", e.Seq, e.Hash)
	}
	return 0, nil
}

func verify(args []string, env Env) (int, error) {
	f, err := parseFlags(args, []string{"head", "pub"}, nil)
	if err != nil {
		return 0, err
	}
	path, err := oneLog(f)
	if err != nil {
		return 0, err
	}
	if (f.values["head"] == "") != (f.values["pub"] == "") {
		return 0, usageError("--head and --pub go together: a checkpoint is only worth anything checked against a key")
	}
	var cp *chainlog.Checkpoint
	var pub ed25519.PublicKey
	if f.values["head"] != "" {
		cp = &chainlog.Checkpoint{}
		if err := chainlog.ReadJSON(f.values["head"], cp); err != nil {
			return 0, err
		}
		var pk chainlog.PublicKey
		if err := chainlog.ReadJSON(f.values["pub"], &pk); err != nil {
			return 0, err
		}
		if pub, err = pk.Verifier(); err != nil {
			return 0, fmt.Errorf("%s: %w", f.values["pub"], err)
		}
	}
	res, err := chainlog.Verify(path, cp, pub)
	if err != nil {
		return 0, err
	}
	for _, w := range res.Warnings {
		fmt.Fprintf(env.Stdout, "warning: %s\n", w)
	}
	if !res.OK() {
		fmt.Fprintf(env.Stdout, "FAILED: %s\n", res.Problem.Message)
		if res.Problem.Seq <= res.Entries {
			// The chain itself held together all the way; it is the signed checkpoint that disagrees.
			fmt.Fprintf(env.Stdout, "  the chain is consistent for all %d entries, but it contradicts the signed checkpoint: nothing from entry %d on can be trusted\n", res.Entries, res.Problem.Seq)
		} else {
			fmt.Fprintf(env.Stdout, "  %d entries verified before the problem; nothing from entry %d on can be trusted\n", res.Entries, res.Problem.Seq)
		}
		return 1, nil
	}
	if res.Entries == 0 {
		fmt.Fprintln(env.Stdout, "OK: the log is empty")
		return 0, nil
	}
	fmt.Fprintf(env.Stdout, "OK: %d entries, newest #%d %s\n", res.Entries, res.Head.Seq, res.Head.Hash)
	if cp != nil {
		fmt.Fprintf(env.Stdout, "    checkpoint #%d (signed %s by %s) matches; the log is %d entries ahead of it\n", cp.Seq, cp.Time, cp.KeyID, res.Ahead)
	} else {
		fmt.Fprintln(env.Stdout, "    no checkpoint given, so removal or rewriting of the end of the log would not be noticed")
	}
	return 0, nil
}

func checkpoint(args []string, env Env) (int, error) {
	f, err := parseFlags(args, []string{"key", "out"}, nil)
	if err != nil {
		return 0, err
	}
	path, err := oneLog(f)
	if err != nil {
		return 0, err
	}
	if f.values["key"] == "" {
		return 0, usageError("checkpoint needs --key FILE")
	}
	var priv chainlog.PrivateKey
	if err := chainlog.ReadJSON(f.values["key"], &priv); err != nil {
		return 0, err
	}
	// Never sign a log that does not verify: that would bless the tampering.
	res, err := chainlog.Verify(path, nil, nil)
	if err != nil {
		return 0, err
	}
	if !res.OK() {
		fmt.Fprintf(env.Stdout, "FAILED: %s\n  refusing to sign a log that does not verify\n", res.Problem.Message)
		return 1, nil
	}
	if res.Entries == 0 {
		return 0, errors.New("the log is empty; there is nothing to sign")
	}
	cp, err := priv.Sign(res.Head, env.Now())
	if err != nil {
		return 0, err
	}
	if out := f.values["out"]; out != "" {
		if err := chainlog.WriteJSON(out, cp, 0o644); err != nil {
			return 0, err
		}
		fmt.Fprintf(env.Stdout, "checkpoint #%d written to %s; copy it somewhere the log's writer cannot change\n", cp.Seq, out)
		return 0, nil
	}
	data, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return 0, err
	}
	_, err = fmt.Fprintf(env.Stdout, "%s\n", data)
	return 0, err
}

func show(args []string, env Env) (int, error) {
	f, err := parseFlags(args, []string{"from", "count"}, nil)
	if err != nil {
		return 0, err
	}
	path, err := oneLog(f)
	if err != nil {
		return 0, err
	}
	from, count := uint64(1), uint64(0)
	if s := f.values["from"]; s != "" {
		if from, err = strconv.ParseUint(s, 10, 64); err != nil || from == 0 {
			return 0, usageError("--from is an entry number, 1 or more")
		}
	}
	if s := f.values["count"]; s != "" {
		if count, err = strconv.ParseUint(s, 10, 64); err != nil || count == 0 {
			return 0, usageError("--count is a number of entries, 1 or more")
		}
	}
	file, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer file.Close()
	sc := bufio.NewScanner(file)
	sc.Buffer(make([]byte, 0, 64*1024), chainlog.MaxRecordBytes+2)
	shown := uint64(0)
	for sc.Scan() {
		e, err := chainlog.ParseEntry(sc.Bytes())
		if err != nil {
			return 0, fmt.Errorf("%s: %w (run `verify`)", path, err)
		}
		if e.Seq < from {
			continue
		}
		fmt.Fprintf(env.Stdout, "#%d %s %s\n", e.Seq, e.Time, e.Data)
		shown++
		if count > 0 && shown >= count {
			break
		}
	}
	return 0, sc.Err()
}

func repair(args []string, env Env) (int, error) {
	f, err := parseFlags(args, nil, []string{"yes"})
	if err != nil {
		return 0, err
	}
	path, err := oneLog(f)
	if err != nil {
		return 0, err
	}
	if !f.bools["yes"] {
		return 0, usageError("repair deletes the incomplete final record; pass --yes to confirm")
	}
	removed, err := chainlog.Open(path, chainlog.Options{}).Repair()
	if err != nil {
		return 0, err
	}
	if removed == 0 {
		fmt.Fprintln(env.Stdout, "nothing to repair: the log ends in a complete record")
	} else {
		fmt.Fprintf(env.Stdout, "removed %d bytes of incomplete record from the end of %s\n", removed, path)
	}
	return 0, nil
}
