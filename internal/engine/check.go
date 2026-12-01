package engine

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sun-asterisk-research/sopsman/internal/files"
	"github.com/sun-asterisk-research/sopsman/internal/secret"
)

type fileState struct {
	entry      files.Entry
	recipients []string
	plain, enc bool
	// encKeys are the key ids in the encrypted file's metadata.
	encKeys []string
	// encState: "missing", "ok", "unknown" (unreadable metadata), or a
	// description of what is stale.
	encState string
	// decrypt: "yes", "no key", "-" (no encrypted file) or "error".
	decrypt string
	// drift is set when the plaintext differs from the decrypted content.
	drift bool
	// plainData and decrypted are the plaintext and the decrypted content,
	// when present. They are secret: compare them, never print them.
	plainData, decrypted []byte
	err                  error
}

func (e *Engine) inspect(en files.Entry) fileState {
	s := fileState{entry: en, encState: "missing", decrypt: "-"}
	rule, names, ks, err := e.rule(en)
	if err != nil {
		s.err = err
		return s
	}
	s.recipients = names
	plain, err := files.ReadOptional(e.abs(en.Plain))
	if err != nil {
		s.err = err
		return s
	}
	s.plain = plain != nil
	s.plainData = plain
	enc, err := files.ReadOptional(e.abs(en.Enc))
	if err != nil {
		s.err = err
		return s
	}
	if enc == nil {
		return s
	}
	s.enc = true
	f, err := secret.Load(en.Format(), enc)
	if err != nil {
		s.encState, s.decrypt, s.err = "unknown", "error", err
		return s
	}
	var stale []string
	want := secret.KeyIDsOf(ks)
	have := f.KeyIDs()
	s.encKeys = have
	if !slices.Equal(want, have) {
		var parts []string
		if add := diff(want, have); len(add) > 0 {
			parts = append(parts, "+"+e.describeKeys(add))
		}
		if rm := diff(have, want); len(rm) > 0 {
			parts = append(parts, "-"+e.describeKeys(rm))
		}
		stale = append(stale, "recipients "+strings.Join(parts, " "))
	}
	if !f.OptionsMatch(rule.Options) {
		stale = append(stale, "options")
	}
	s.encState = "ok"
	if len(stale) > 0 {
		s.encState = "stale " + strings.Join(stale, ", ")
	}
	decrypted, err := f.Decrypt(e.Services)
	var nk *secret.NoKeyError
	switch {
	case errors.As(err, &nk):
		s.decrypt = "no key"
	case err != nil:
		s.decrypt, s.err = "error", err
		return s
	default:
		s.decrypt = "yes"
		s.decrypted = decrypted
		s.drift = plain != nil && !equalNormalized(en, plain, decrypted)
	}
	return s
}

// CheckOptions controls Check.
type CheckOptions struct {
	// RuleWarnings warns about rules that match no file or whose files all
	// belong to earlier rules. It needs every entry, so it is meaningless
	// when the entries were narrowed to paths.
	RuleWarnings bool
}

// Check reports, without writing anything, every entry whose encrypted file is
// missing or stale, whose plaintext (when decryptable) differs from the
// encrypted content, whose plaintext is tracked by git or not gitignored, or
// whose untracked encrypted file is gitignored. It returns ErrFailed if any
// problem was found; rule warnings do not fail.
func (e *Engine) Check(entries []files.Entry, opts CheckOptions) error {
	states := parallel(e, entries, e.inspect)
	git, skipped, err := e.gitState(entries)
	if err != nil {
		return err
	}
	if skipped != "" {
		fmt.Fprintf(e.Out, "warning: gitignore checks skipped: %s\n", skipped)
	}
	problems := 0
	report := func(path, msg string) {
		problems++
		e.line("problem", path, msg)
	}
	for _, s := range states {
		en := s.entry
		if s.err != nil {
			report(en.Plain, s.err.Error())
			continue
		}
		if s.plain && !s.enc {
			report(en.Plain, "not encrypted")
		}
		if strings.HasPrefix(s.encState, "stale") {
			report(en.Enc, s.encState)
		}
		if s.drift {
			report(en.Plain, "plaintext differs from encrypted file; run encrypt or decrypt")
		}
		if git != nil {
			if git.tracked[en.Plain] {
				report(en.Plain, "plaintext is tracked by git")
			} else if !git.ignored[en.Plain] {
				report(en.Plain, "plaintext is not gitignored")
			}
			// A tracked file is still committed when it changes.
			if !git.tracked[en.Enc] && git.ignored[en.Enc] {
				report(en.Enc, "encrypted file is gitignored; it will not be committed")
			}
		}
	}
	var warnings []string
	if opts.RuleWarnings {
		warnings = e.ruleWarnings(entries)
	}
	for _, w := range warnings {
		e.line("warning", w, "")
	}
	summary := fmt.Sprintf("%d files checked, %d problems", len(states), problems)
	if len(warnings) > 0 {
		summary += fmt.Sprintf(", %d %s", len(warnings), plural(len(warnings), "warning", "warnings"))
	}
	fmt.Fprintln(e.Out, summary)
	if problems > 0 {
		return ErrFailed
	}
	return nil
}

// ruleWarnings describes rules that manage no entry: those no entry matches,
// and those whose every matching entry belongs to an earlier rule. Discovery
// keeps every file any rule matches, so the entries are all such files.
func (e *Engine) ruleWarnings(entries []files.Entry) []string {
	matched := make([]bool, len(e.Config.Rules))
	used := make([]bool, len(e.Config.Rules))
	firsts := make([][]int, len(e.Config.Rules))
	for _, en := range entries {
		used[en.Rule] = true
		for _, i := range files.MatchingRules(e.Config.Rules, en.Plain, en.Enc) {
			matched[i] = true
			if !slices.Contains(firsts[i], en.Rule) {
				firsts[i] = append(firsts[i], en.Rule)
			}
		}
	}
	var out []string
	for i := range e.Config.Rules {
		switch {
		case !matched[i]:
			out = append(out, fmt.Sprintf("rule %d matches no file", i+1))
		case !used[i]:
			slices.Sort(firsts[i])
			var names []string
			for _, r := range firsts[i] {
				names = append(names, fmt.Sprint(r+1))
			}
			out = append(out, fmt.Sprintf("rule %d is never used: its files all match %s %s first",
				i+1, plural(len(names), "rule", "rules"), strings.Join(names, ", ")))
		}
	}
	return out
}

type gitState struct {
	tracked map[string]bool
	ignored map[string]bool
}

// gitState returns which plaintext and encrypted paths are tracked and which
// are ignored.
// It returns nil state and a non-empty reason when the git checks cannot run;
// the reason is empty when the config root is simply not in a git work tree.
func (e *Engine) gitState(entries []files.Entry) (*gitState, string, error) {
	if _, err := exec.LookPath("git"); err != nil {
		return nil, "git is not installed", nil
	}
	if out, err := e.gitCmd(nil, "rev-parse", "--is-inside-work-tree").CombinedOutput(); err != nil {
		msg := strings.TrimSpace(string(out))
		if strings.Contains(msg, "not a git repository") {
			return nil, "", nil
		}
		return nil, "git rev-parse failed: " + firstLine(msg), nil
	}
	st := &gitState{tracked: map[string]bool{}, ignored: map[string]bool{}}
	if len(entries) == 0 {
		return st, "", nil
	}
	var paths []string
	for _, en := range entries {
		paths = append(paths, en.Plain, en.Enc)
	}

	// Paths are relative to the config root, which is git's working directory.
	out, err := e.git(nil, "ls-files", "-z", "--", ".")
	if err != nil {
		return nil, "", err
	}
	for _, p := range splitNul(out) {
		st.tracked[p] = true
	}

	// --no-index also reports ignore patterns for tracked files; exit status 1
	// means nothing is ignored.
	out, err = e.gitCmd([]byte(strings.Join(paths, "\x00")+"\x00"), "check-ignore", "--no-index", "-z", "--stdin").Output()
	var exitErr *exec.ExitError
	if err != nil && (!errors.As(err, &exitErr) || exitErr.ExitCode() != 1) {
		return nil, "", fmt.Errorf("git check-ignore: %w", err)
	}
	for _, p := range splitNul(out) {
		st.ignored[p] = true
	}
	return st, "", nil
}

// gitCmd builds a git command run in the config root. Repository-location
// variables are removed: git hooks export GIT_DIR (and, in linked worktrees,
// no GIT_WORK_TREE), which would make git treat the config root as the top of
// the work tree. A relative GIT_INDEX_FILE would resolve against the wrong
// directory, so only an absolute one (such as a partial-commit index) is kept.
func (e *Engine) gitCmd(stdin []byte, args ...string) *exec.Cmd {
	cmd := exec.Command("git", append([]string{"-C", e.Config.Root}, args...)...)
	for _, kv := range os.Environ() {
		name, val, _ := strings.Cut(kv, "=")
		switch name {
		case "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_PREFIX":
			continue
		case "GIT_INDEX_FILE":
			if !filepath.IsAbs(val) {
				continue
			}
		}
		cmd.Env = append(cmd.Env, kv)
	}
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	return cmd
}

func (e *Engine) git(stdin []byte, args ...string) ([]byte, error) {
	out, err := e.gitCmd(stdin, args...).Output()
	if err != nil {
		return nil, fmt.Errorf("git %s: %w", args[0], err)
	}
	return out, nil
}

func splitNul(b []byte) []string {
	var out []string
	for _, p := range strings.Split(string(b), "\x00") {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func diff(a, b []string) []string {
	var out []string
	for _, v := range a {
		if !slices.Contains(b, v) {
			out = append(out, v)
		}
	}
	return out
}
