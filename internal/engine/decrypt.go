package engine

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/pmezard/go-difflib/difflib"

	"github.com/sun-asterisk-research/sopsman/internal/files"
	"github.com/sun-asterisk-research/sopsman/internal/secret"
)

// Choice is a user's answer to an overwrite prompt.
type Choice int

const (
	ChoiceNo Choice = iota
	ChoiceYes
	ChoiceDiff
)

// Prompter asks whether to overwrite a locally modified plaintext. A nil
// Prompter means the session is non-interactive.
type Prompter interface {
	Confirm(question string) (Choice, error)
}

// DecryptOptions controls Decrypt.
type DecryptOptions struct {
	// Force overwrites locally modified plaintexts without asking.
	Force bool
	// Ask asks before overwriting any plaintext that differs from the
	// encrypted content. Without it, only plaintexts edited since sopsman last
	// synced them are asked about, which needs git to record what was synced;
	// outside git, plaintexts are overwritten.
	Ask      bool
	Prompter Prompter
}

type decryptPlan struct {
	entry files.Entry
	plain []byte
	// local is the existing plaintext, or nil if there is none.
	local []byte
	// state is one of: "", "unchanged", "skipped", "write", "conflict".
	state  string
	detail string
	err    error
}

// Decrypt writes the plaintext (mode 0600) of every entry the available keys can
// decrypt. Entries without a key are skipped. When a local plaintext differs
// from the encrypted content and may hold edits (see DecryptOptions.Ask), the
// user is asked; without a prompter the file is skipped and Decrypt returns
// ErrFailed, unless opts.Force is set.
func (e *Engine) Decrypt(entries []files.Entry, opts DecryptOptions) error {
	plans := parallel(e, entries, e.planDecrypt)
	r := &changeReport{e: e}
	base := e.loadBaseline()
	defer base.save()
	failed := false
	for _, p := range plans {
		en := p.entry
		key := e.abs(en.Plain)
		switch p.state {
		case "":
			if p.err != nil {
				failed = true
				r.notice("error", en.Enc, p.err.Error())
			}
			continue
		case "skipped":
			r.withoutKey(en.Plain, p.detail)
			continue
		case "unchanged":
			// Tighten permissions of plaintexts written by other tools.
			if err := os.Chmod(e.abs(en.Plain), 0o600); err != nil {
				failed = true
				r.notice("error", en.Plain, err.Error())
				continue
			}
			base.record(key, p.plain)
			r.same(en.Plain)
			continue
		case "conflict":
			// Outdated but unedited plaintexts are replaced without asking.
			if !opts.Ask && (base == nil || base.matches(key, p.local)) {
				break
			}
			ok, err := e.resolveConflict(p, opts)
			if err != nil {
				r.print()
				return err
			}
			if !ok {
				failed = true
				r.notice("skipped", en.Plain, "local changes not overwritten")
				continue
			}
		}
		if err := writeFile(e.abs(en.Plain), p.plain, 0o600); err != nil {
			failed = true
			r.notice("error", en.Plain, err.Error())
			continue
		}
		base.record(key, p.plain)
		note := ""
		if p.local == nil {
			note = "new"
		}
		r.changed(en.Plain, p.local, p.plain, note)
	}
	if len(entries) > 0 {
		r.print()
	}
	attempted := 0
	for _, p := range plans {
		if p.state != "" {
			attempted++
		}
	}
	e.noKeyHint(attempted, r.noKey)
	if failed {
		return ErrFailed
	}
	return nil
}

func (e *Engine) resolveConflict(p decryptPlan, opts DecryptOptions) (bool, error) {
	if opts.Force {
		return true, nil
	}
	if opts.Prompter == nil {
		return false, nil
	}
	label := "Conflict"
	if e.Color {
		label = ansiBold + ansiRed + label + ansiReset
	}
	q := fmt.Sprintf("%s: %s - overwrite? [y]es / [n]o / [d]iff: ", label, p.entry.Plain)
	for {
		c, err := opts.Prompter.Confirm(q)
		if err != nil {
			return false, err
		}
		switch c {
		case ChoiceYes:
			return true, nil
		case ChoiceNo:
			return false, nil
		case ChoiceDiff:
			d := unifiedDiff(p.local, p.plain, "local "+p.entry.Plain, "encrypted "+p.entry.Enc)
			if e.Color {
				d = colorDiff(d)
			}
			fmt.Fprint(e.Out, d)
		}
	}
}

func unifiedDiff(a, b []byte, from, to string) string {
	s, err := difflib.GetUnifiedDiffString(difflib.UnifiedDiff{
		A:        difflib.SplitLines(string(a)),
		B:        difflib.SplitLines(string(b)),
		FromFile: from,
		ToFile:   to,
		Context:  3,
	})
	if err != nil {
		return err.Error() + "\n"
	}
	return s
}

// colorDiff colors a unified diff as git does: headers bold, hunk headers
// cyan, deletions red and insertions green.
func colorDiff(d string) string {
	lines := strings.SplitAfter(d, "\n")
	for i, l := range lines {
		color := ""
		switch {
		case strings.HasPrefix(l, "---"), strings.HasPrefix(l, "+++"):
			color = ansiBold
		case strings.HasPrefix(l, "@@"):
			color = ansiCyan
		case strings.HasPrefix(l, "-"):
			color = ansiRed
		case strings.HasPrefix(l, "+"):
			color = ansiGreen
		}
		if color != "" {
			body, nl := strings.CutSuffix(l, "\n")
			lines[i] = color + body + ansiReset
			if nl {
				lines[i] += "\n"
			}
		}
	}
	return strings.Join(lines, "")
}

func (e *Engine) planDecrypt(en files.Entry) decryptPlan {
	p := decryptPlan{entry: en}
	enc, err := files.ReadOptional(e.abs(en.Enc))
	if err != nil || enc == nil {
		p.err = err
		return p
	}
	f, err := secret.Load(en.Format(), enc)
	if err != nil {
		p.err = err
		return p
	}
	plain, err := f.Decrypt(e.Services)
	if err != nil {
		var nk *secret.NoKeyError
		if errors.As(err, &nk) {
			p.state, p.detail = "skipped", e.noKeyDetail(err)
		} else {
			p.err = err
		}
		return p
	}
	p.plain = plain
	local, err := files.ReadOptional(e.abs(en.Plain))
	p.local = local
	switch {
	case err != nil:
		p.err = err
	case local == nil:
		p.state = "write"
	case string(local) == string(plain):
		p.state = "unchanged"
	case equalNormalized(en, local, plain):
		// Same content, different formatting: nothing would be lost.
		p.state = "write"
	default:
		p.state = "conflict"
	}
	return p
}
