package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// baseline records, per plaintext, a hash of the content sopsman last wrote or
// confirmed in sync with its encrypted file. A plaintext that still matches
// its baseline has no local edits, so decrypt may replace it without asking.
//
// It lives in the git directory (per worktree), so it is never committed and
// needs no gitignore entry. It is a cache: when it is missing or unreadable,
// every differing plaintext is treated as possibly edited.
type baseline struct {
	path   string
	hashes map[string]string
	dirty  bool
}

// loadBaseline returns the baseline of the config's git repository, or nil
// when the config is not inside a git work tree.
func (e *Engine) loadBaseline() *baseline {
	if _, err := exec.LookPath("git"); err != nil {
		return nil
	}
	out, err := e.git(nil, "rev-parse", "--absolute-git-dir")
	if err != nil {
		return nil
	}
	b := &baseline{
		path:   filepath.Join(strings.TrimSpace(string(out)), "sopsman", "baseline.json"),
		hashes: map[string]string{},
	}
	if data, err := os.ReadFile(b.path); err == nil {
		_ = json.Unmarshal(data, &b.hashes)
	}
	return b
}

func hashOf(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

// matches reports whether content is the recorded baseline of path. A nil
// baseline matches nothing.
func (b *baseline) matches(path string, content []byte) bool {
	if b == nil {
		return false
	}
	h, ok := b.hashes[path]
	return ok && h == hashOf(content)
}

// record sets content as the baseline of path. It is a no-op on a nil baseline.
func (b *baseline) record(path string, content []byte) {
	if b == nil {
		return
	}
	if h := hashOf(content); b.hashes[path] != h {
		b.hashes[path] = h
		b.dirty = true
	}
}

// forget removes the baseline of path. It is a no-op on a nil baseline.
func (b *baseline) forget(path string) {
	if b == nil {
		return
	}
	if _, ok := b.hashes[path]; ok {
		delete(b.hashes, path)
		b.dirty = true
	}
}

// save writes the baseline if it changed. Failures are ignored: a missing
// baseline only means decrypt asks again.
func (b *baseline) save() {
	if b == nil || !b.dirty {
		return
	}
	data, err := json.MarshalIndent(b.hashes, "", "  ")
	if err != nil || os.MkdirAll(filepath.Dir(b.path), 0o700) != nil {
		return
	}
	_ = writeFile(b.path, data, 0o600)
}
