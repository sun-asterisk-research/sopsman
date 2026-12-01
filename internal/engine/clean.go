package engine

import (
	"bytes"
	"fmt"
	"os"

	"github.com/sun-asterisk-research/sopsman/internal/files"
)

// Clean deletes every plaintext whose content is safely held by its encrypted
// file: the encrypted file decrypts with the available keys, and the
// plaintext is byte-identical to the decrypted content, or equal after
// normalization and recorded in the baseline as written or encrypted by
// sopsman. Normalization ignores formatting and, for some formats, comments,
// so without the baseline record such a plaintext may hold something only it
// has. Every other plaintext is kept with the reason. Files are deleted only
// after every entry was inspected. It returns ErrFailed when any plaintext is
// kept.
func (e *Engine) Clean(entries []files.Entry) error {
	states := parallel(e, entries, e.inspect)
	base := e.loadBaseline()
	defer base.save()
	removed, kept := 0, 0
	for _, s := range states {
		path := e.abs(s.entry.Plain)
		if !s.plain && (s.err == nil || !exists(path)) {
			// No plaintext, or an error before the plaintext was read.
			continue
		}
		reason := e.cleanBlocker(s, base)
		if reason == "" {
			reason = removeIfUnchanged(path, s.plainData)
		}
		if reason != "" {
			kept++
			e.line("kept", s.entry.Plain, reason)
			continue
		}
		base.forget(path)
		removed++
		e.line("removed", s.entry.Plain, "")
	}
	fmt.Fprintf(e.Out, "%d removed, %d kept\n", removed, kept)
	if kept > 0 {
		return ErrFailed
	}
	return nil
}

// cleanBlocker returns why the plaintext of s must be kept, or "" when its
// content is safely held by the encrypted file.
func (e *Engine) cleanBlocker(s fileState, base *baseline) string {
	switch {
	case s.err != nil:
		return firstLine(s.err.Error())
	case !s.enc:
		return "not encrypted; run encrypt"
	case s.decrypt != "yes":
		return "no key; cannot verify"
	case s.drift:
		return "modified; run encrypt or decrypt"
	case bytes.Equal(s.plainData, s.decrypted):
		return ""
	case base.matches(e.abs(s.entry.Plain), s.plainData):
		// Only formatting differs, and sopsman wrote or encrypted these bytes.
		return ""
	}
	return "formatting differs; run decrypt"
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// removeIfUnchanged deletes path unless its content changed since it was
// inspected, returning why it was kept, or "" once it is removed.
func removeIfUnchanged(path string, inspected []byte) string {
	cur, err := os.ReadFile(path)
	if err != nil {
		return firstLine(err.Error())
	}
	if !bytes.Equal(cur, inspected) {
		return "changed during clean"
	}
	if err := os.Remove(path); err != nil {
		return firstLine(err.Error())
	}
	return ""
}
