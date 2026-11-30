package engine

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/sun-asterisk-research/sopsman/internal/files"
	"github.com/sun-asterisk-research/sopsman/internal/secret"
)

type encryptPlan struct {
	entry  files.Entry
	result *secret.Result
	// plain is the local plaintext, nil when absent.
	plain []byte
	// before and after are the normalized plaintext the encrypted file held
	// and will hold; before is nil for a new encrypted file.
	before, after []byte
	// warning is set when the file was skipped for a reason the user should see.
	warning string
	// stale is set when the plaintext is older than a differing encrypted file.
	stale bool
	err   error
}

// EncryptOptions controls Encrypt.
type EncryptOptions struct {
	// Force encrypts plaintexts even when the encrypted file is newer.
	Force bool
}

// Encrypt encrypts every entry whose plaintext exists, writing only files whose
// content, recipients or options changed. Files that cannot be decrypted are
// skipped; a plaintext present for such a file is reported as a warning.
//
// A plaintext whose content differs from an encrypted file that was encrypted
// after the plaintext was last modified is stale (for example, a teammate's
// newer version was pulled); it is refused unless opts.Force is set, so it
// cannot silently revert the newer content.
func (e *Engine) Encrypt(entries []files.Entry, opts EncryptOptions) error {
	plans := parallel(e, entries, func(en files.Entry) encryptPlan { return e.planEncrypt(en, opts) })
	r := &changeReport{e: e}
	base := e.loadBaseline()
	defer base.save()
	failed := false
	for _, p := range plans {
		en := p.entry
		switch {
		case p.err != nil:
			failed = true
			r.notice("error", en.Plain, p.err.Error())
		case p.stale:
			failed = true
			r.notice("skipped", en.Plain, "encrypted file is newer than your plaintext; run decrypt first, or encrypt --force")
		case p.warning != "":
			r.notice("warning", en.Plain, p.warning)
		case p.result == nil:
			// No plaintext: nothing to encrypt.
		case p.result.Action == secret.Unchanged:
			if p.plain != nil {
				base.record(e.abs(en.Plain), p.plain)
			}
			r.same(en.Plain)
		default:
			if err := writeFile(e.abs(en.Enc), p.result.Output, 0o644); err != nil {
				failed = true
				r.notice("error", en.Plain, err.Error())
				continue
			}
			if p.plain != nil {
				base.record(e.abs(en.Plain), p.plain)
			}
			r.changed(en.Plain, p.before, p.after, e.changeNote(p.result))
		}
	}
	if len(entries) > 0 {
		r.print()
	}
	if failed {
		return ErrFailed
	}
	return nil
}

// changeNote says what changed besides content: a new file, or recipients.
func (e *Engine) changeNote(r *secret.Result) string {
	var parts []string
	switch r.Action {
	case secret.Created:
		parts = append(parts, "new")
	case secret.Rekeyed, secret.Rotated:
		parts = append(parts, string(r.Action))
	}
	if len(r.Added) > 0 {
		parts = append(parts, "+"+e.describeKeys(r.Added))
	}
	if len(r.Removed) > 0 {
		parts = append(parts, "-"+e.describeKeys(r.Removed))
	}
	return strings.Join(parts, " ")
}

func (e *Engine) planEncrypt(en files.Entry, opts EncryptOptions) encryptPlan {
	p := encryptPlan{entry: en}
	plain, err := files.ReadOptional(e.abs(en.Plain))
	if err != nil {
		p.err = err
		return p
	}
	p.plain = plain
	enc, err := files.ReadOptional(e.abs(en.Enc))
	if err != nil || (plain == nil && enc == nil) {
		p.err = err
		return p
	}
	rule, _, ks, err := e.rule(en)
	if err != nil {
		p.err = err
		return p
	}
	req := secret.Request{
		Format:   en.Format(),
		Plain:    plain,
		Keys:     ks,
		Options:  rule.Options,
		FilePath: e.abs(en.Plain),
		Services: e.Services,
	}
	if enc != nil {
		f, err := secret.Load(en.Format(), enc)
		if err != nil {
			p.err = fmt.Errorf("%s: %w", en.Enc, err)
			return p
		}
		stale := !slices.Equal(f.KeyIDs(), secret.KeyIDsOf(ks)) || !f.OptionsMatch(rule.Options)
		if plain == nil && !stale {
			// Nothing to encrypt and nothing to re-key.
			return p
		}
		decrypted, err := f.Decrypt(e.Services)
		if err != nil {
			var nk *secret.NoKeyError
			switch {
			case !errors.As(err, &nk):
				p.err = fmt.Errorf("%s: %w", en.Enc, err)
			case plain != nil:
				p.warning = "plaintext present but " + e.noKeyDetail(err) + "; not encrypted"
			default:
				p.warning = "recipients or options changed but " + e.noKeyDetail(err) + "; not re-keyed"
			}
			return p
		}
		p.before = decrypted
		if plain == nil {
			// Re-key or rotate from the decrypted content.
			req.Plain = decrypted
		} else if !opts.Force && !equalNormalized(en, plain, decrypted) {
			info, err := os.Stat(e.abs(en.Plain))
			if err != nil {
				p.err = err
				return p
			}
			if f.LastModified().After(info.ModTime()) {
				p.stale = true
				return p
			}
		}
		req.Existing = f
	}
	p.result, p.err = secret.Encrypt(req)
	if p.err == nil && p.result.Action != secret.Unchanged {
		// The encrypted file stores normalized content, so diff that:
		// formatting of the local plaintext does not count as a change.
		p.before, p.after = normalized(en, p.before), normalized(en, req.Plain)
	}
	return p
}

func normalized(en files.Entry, b []byte) []byte {
	if b == nil {
		return nil
	}
	if n, _, err := secret.Normalize(en.Format(), b); err == nil {
		return n
	}
	return b
}
