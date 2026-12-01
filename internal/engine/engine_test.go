package engine

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sun-asterisk-research/sopsman/internal/config"
	"github.com/sun-asterisk-research/sopsman/internal/files"
	"github.com/sun-asterisk-research/sopsman/internal/testutil"
)

type project struct {
	t    *testing.T
	root string
	out  bytes.Buffer
	eng  *Engine
}

func newProject(t *testing.T, cfg string, contents map[string]string) *project {
	t.Helper()
	p := &project{t: t, root: t.TempDir()}
	p.write("sopsman.yml", cfg)
	for name, c := range contents {
		p.write(name, c)
	}
	p.reload()
	return p
}

func (p *project) reload() {
	p.t.Helper()
	c, err := config.Load(filepath.Join(p.root, "sopsman.yml"))
	if err != nil {
		p.t.Fatal(err)
	}
	p.eng = New(c, &p.out)
}

func (p *project) write(name, content string) {
	p.t.Helper()
	full := filepath.Join(p.root, name)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		p.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		p.t.Fatal(err)
	}
}

func (p *project) read(name string) string {
	p.t.Helper()
	b, err := os.ReadFile(filepath.Join(p.root, name))
	if err != nil {
		p.t.Fatal(err)
	}
	return string(b)
}

func (p *project) entries() []files.Entry {
	p.t.Helper()
	es, err := p.eng.Entries(p.root, nil)
	if err != nil {
		p.t.Fatal(err)
	}
	return es
}

func (p *project) encrypt(es []files.Entry) error { return p.eng.Encrypt(es, EncryptOptions{}) }

func (p *project) check(es []files.Entry) error {
	return p.eng.Check(es, CheckOptions{RuleWarnings: true})
}

// run executes fn, returning its error and the output it printed.
func (p *project) run(fn func([]files.Entry) error) (string, error) {
	p.out.Reset()
	err := fn(p.entries())
	return p.out.String(), err
}

func configFor(ids ...testutil.Identity) string {
	var b strings.Builder
	b.WriteString("recipients:\n")
	names := []string{"alice", "bob", "carol"}
	var members []string
	for i, id := range ids {
		b.WriteString("  " + names[i] + ": { age: " + id.Recipient + " }\n")
		members = append(members, names[i])
	}
	b.WriteString("rules:\n  - files: [\"**/secret*.*\"]\n    recipients: [" + strings.Join(members, ", ") + "]\n")
	return b.String()
}

const secretYAML = "token: abc\npassword: hunter2\n"

func TestEncryptThenUnchangedThenDecrypt(t *testing.T) {
	alice := testutil.NewIdentity(t)
	testutil.UseIdentities(t, alice)
	p := newProject(t, configFor(alice), map[string]string{"app/secret.yaml": secretYAML})

	out, err := p.run(p.encrypt)
	if err != nil || !strings.Contains(out, " app/secret.yaml | 2 ++ (new)\n1 file changed, 2 insertions(+)\n") {
		t.Fatalf("encrypt: %v\n%s", err, out)
	}
	enc := p.read("app/secret.enc.yaml")

	out, err = p.run(p.encrypt)
	if err != nil || out != "Up to date (1 file)\n" || p.read("app/secret.enc.yaml") != enc {
		t.Fatalf("second encrypt: %v\n%s", err, out)
	}

	if err := os.Remove(filepath.Join(p.root, "app/secret.yaml")); err != nil {
		t.Fatal(err)
	}
	out, err = p.run(func(es []files.Entry) error { return p.eng.Decrypt(es, DecryptOptions{}) })
	if err != nil || p.read("app/secret.yaml") != secretYAML {
		t.Fatalf("decrypt: %v\n%s", err, out)
	}
	info, _ := os.Stat(filepath.Join(p.root, "app/secret.yaml"))
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("plaintext mode = %v, want 0600", info.Mode().Perm())
	}
}

func TestNoKey(t *testing.T) {
	alice, mallory := testutil.NewIdentity(t), testutil.NewIdentity(t)
	testutil.UseIdentities(t, alice)
	p := newProject(t, configFor(alice), map[string]string{"secret.yaml": secretYAML})
	if _, err := p.run(p.encrypt); err != nil {
		t.Fatal(err)
	}
	enc := p.read("secret.enc.yaml")

	testutil.UseIdentities(t, mallory)
	p.write("secret.yaml", "token: changed\n")
	out, err := p.run(p.encrypt)
	if err != nil || !strings.Contains(out, "warning    secret.yaml (plaintext present but no key; not encrypted)") {
		t.Fatalf("encrypt without key: %v\n%s", err, out)
	}
	if p.read("secret.enc.yaml") != enc {
		t.Fatal("encrypted file modified without a key")
	}
	out, err = p.run(func(es []files.Entry) error { return p.eng.Decrypt(es, DecryptOptions{}) })
	if err != nil || strings.Contains(out, "skipped    ") || !strings.Contains(out, "Nothing to do; 1 skipped (no key)\n") {
		t.Fatalf("decrypt without key: %v\n%s", err, out)
	}
	p.eng.Verbose = true
	out, err = p.run(func(es []files.Entry) error { return p.eng.Decrypt(es, DecryptOptions{}) })
	if err != nil || !strings.Contains(out, "skipped    secret.yaml (no key: ") {
		t.Fatalf("verbose decrypt without key: %v\n%s", err, out)
	}
}

type scriptedPrompter struct {
	answers   []Choice
	questions []string
}

func (s *scriptedPrompter) Confirm(q string) (Choice, error) {
	s.questions = append(s.questions, q)
	if len(s.answers) == 0 {
		return ChoiceNo, errors.New("unexpected prompt")
	}
	c := s.answers[0]
	s.answers = s.answers[1:]
	return c, nil
}

func TestDecryptConflict(t *testing.T) {
	alice := testutil.NewIdentity(t)
	testutil.UseIdentities(t, alice)
	p := newProject(t, configFor(alice), map[string]string{"secret.yaml": secretYAML})
	if _, err := p.run(p.encrypt); err != nil {
		t.Fatal(err)
	}
	decrypt := func(opts DecryptOptions) (string, error) {
		return p.run(func(es []files.Entry) error { return p.eng.Decrypt(es, opts) })
	}

	// Formatting-only difference: overwritten without asking.
	p.write("secret.yaml", "token:   abc\npassword: hunter2\n")
	if out, err := decrypt(DecryptOptions{}); err != nil || p.read("secret.yaml") != secretYAML {
		t.Fatalf("reformatted: %v\n%s", err, out)
	}

	local := "token: abc\npassword: local-edit\n"

	// Outside git nothing records what was synced, so differing plaintexts
	// are overwritten unless asking is opted into.
	p.write("secret.yaml", local)
	if out, err := decrypt(DecryptOptions{}); err != nil || p.read("secret.yaml") != secretYAML {
		t.Fatalf("default outside git: %v\n%s", err, out)
	}

	p.write("secret.yaml", local)
	out, err := decrypt(DecryptOptions{Ask: true})
	if !errors.Is(err, ErrFailed) || p.read("secret.yaml") != local || !strings.Contains(out, "local changes not overwritten") {
		t.Fatalf("non-interactive: %v\n%s", err, out)
	}

	prompter := &scriptedPrompter{answers: []Choice{ChoiceDiff, ChoiceNo}}
	out, err = decrypt(DecryptOptions{Ask: true, Prompter: prompter})
	if !errors.Is(err, ErrFailed) || p.read("secret.yaml") != local {
		t.Fatalf("answered no: %v\n%s", err, out)
	}
	if q := "Conflict: secret.yaml - overwrite? [y]es / [n]o / [d]iff: "; len(prompter.questions) != 2 || prompter.questions[0] != q {
		t.Fatalf("questions = %q, want %q twice", prompter.questions, q)
	}
	if !strings.Contains(out, "-password: local-edit") || !strings.Contains(out, "+password: hunter2") {
		t.Fatalf("diff not shown:\n%s", out)
	}

	if _, err := decrypt(DecryptOptions{Ask: true, Prompter: &scriptedPrompter{answers: []Choice{ChoiceYes}}}); err != nil || p.read("secret.yaml") != secretYAML {
		t.Fatalf("answered yes: %v", err)
	}

	p.write("secret.yaml", local)
	if _, err := decrypt(DecryptOptions{Ask: true, Force: true}); err != nil || p.read("secret.yaml") != secretYAML {
		t.Fatalf("force: %v", err)
	}
}

// In git, decrypt replaces plaintexts that are only outdated and asks about
// plaintexts edited since sopsman last synced them.
func TestDecryptBaseline(t *testing.T) {
	alice := testutil.NewIdentity(t)
	testutil.UseIdentities(t, alice)
	p := newProject(t, configFor(alice), map[string]string{"secret.yaml": "v: 1\n"})
	if out, err := exec.Command("git", "-C", p.root, "init", "-q").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
	decrypt := func() (string, error) {
		return p.run(func(es []files.Entry) error { return p.eng.Decrypt(es, DecryptOptions{}) })
	}
	if _, err := p.run(p.encrypt); err != nil {
		t.Fatal(err)
	}
	v1 := p.read("secret.enc.yaml")
	p.write("secret.yaml", "v: 2\n")
	if _, err := p.run(p.encrypt); err != nil {
		t.Fatal(err)
	}

	// The encrypted file moves to other content (as after a pull) while the
	// plaintext is still what was last encrypted: it is replaced silently.
	p.write("secret.enc.yaml", v1)
	if out, err := decrypt(); err != nil || p.read("secret.yaml") != "v: 1\n" {
		t.Fatalf("outdated plaintext: %v\n%s", err, out)
	}

	// The decrypted content becomes the baseline, so a later edit is guarded.
	p.write("secret.yaml", "v: 3\n")
	if out, err := p.run(p.encrypt); err != nil || !strings.Contains(out, "1 file changed") {
		t.Fatalf("encrypt edit: %v\n%s", err, out)
	}
	p.write("secret.enc.yaml", v1)
	p.write("secret.yaml", "v: 4\n")
	out, err := decrypt()
	if !errors.Is(err, ErrFailed) || p.read("secret.yaml") != "v: 4\n" || !strings.Contains(out, "local changes not overwritten") {
		t.Fatalf("edited plaintext: %v\n%s", err, out)
	}

	// Without a recorded baseline, a differing plaintext may hold edits.
	gitDir, err := exec.Command("git", "-C", p.root, "rev-parse", "--absolute-git-dir").Output()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(strings.TrimSpace(string(gitDir)), "sopsman")); err != nil {
		t.Fatal(err)
	}
	p.write("secret.yaml", "v: 3\n")
	if _, err := decrypt(); !errors.Is(err, ErrFailed) || p.read("secret.yaml") != "v: 3\n" {
		t.Fatalf("no baseline: %v", err)
	}
}

func TestRecipientChanges(t *testing.T) {
	alice, bob := testutil.NewIdentity(t), testutil.NewIdentity(t)
	testutil.UseIdentities(t, alice)
	p := newProject(t, configFor(alice), map[string]string{"secret.yaml": secretYAML})
	if _, err := p.run(p.encrypt); err != nil {
		t.Fatal(err)
	}

	p.write("sopsman.yml", configFor(alice, bob))
	p.reload()
	out, err := p.run(p.encrypt)
	if err != nil || !strings.Contains(out, " secret.yaml | 0 (rekeyed +bob)\n") {
		t.Fatalf("add: %v\n%s", err, out)
	}

	p.write("sopsman.yml", configFor(alice))
	p.reload()
	out, err = p.run(p.encrypt)
	if err != nil || !strings.Contains(out, " secret.yaml | 0 (rotated -") {
		t.Fatalf("remove: %v\n%s", err, out)
	}
}

func TestCheck(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	alice, bob := testutil.NewIdentity(t), testutil.NewIdentity(t)
	testutil.UseIdentities(t, alice)
	p := newProject(t, configFor(alice), map[string]string{
		".gitignore":  "secret.*\n!*.enc.*\n",
		"secret.yaml": secretYAML,
	})
	gitCmd := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", p.root}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	gitCmd("init", "-q")

	out, err := p.run(p.check)
	if !errors.Is(err, ErrFailed) || !strings.Contains(out, "secret.yaml (not encrypted)") {
		t.Fatalf("missing encryption: %v\n%s", err, out)
	}

	if _, err := p.run(p.encrypt); err != nil {
		t.Fatal(err)
	}
	if out, err := p.run(p.check); err != nil {
		t.Fatalf("clean check: %v\n%s", err, out)
	}

	p.write("secret.yaml", "token: drifted\n")
	out, err = p.run(p.check)
	if !errors.Is(err, ErrFailed) || !strings.Contains(out, "plaintext differs") {
		t.Fatalf("drift: %v\n%s", err, out)
	}
	p.write("secret.yaml", secretYAML)

	p.write("sopsman.yml", configFor(alice, bob))
	p.reload()
	out, err = p.run(p.check)
	if !errors.Is(err, ErrFailed) || !strings.Contains(out, "stale recipients +bob") {
		t.Fatalf("stale recipients: %v\n%s", err, out)
	}
	p.write("sopsman.yml", configFor(alice))
	p.reload()

	p.write(".gitignore", "")
	out, err = p.run(p.check)
	if !errors.Is(err, ErrFailed) || !strings.Contains(out, "plaintext is not gitignored") {
		t.Fatalf("not ignored: %v\n%s", err, out)
	}
	gitCmd("add", "secret.yaml")
	p.write(".gitignore", "secret.*\n!*.enc.*\n")
	out, err = p.run(p.check)
	if !errors.Is(err, ErrFailed) || !strings.Contains(out, "plaintext is tracked by git") {
		t.Fatalf("tracked: %v\n%s", err, out)
	}
}

func TestStatus(t *testing.T) {
	alice := testutil.NewIdentity(t)
	testutil.UseIdentities(t, alice)
	p := newProject(t, configFor(alice), map[string]string{"secret.yaml": secretYAML, "secret.env": "A=1\n"})
	if _, err := p.run(p.encrypt); err != nil {
		t.Fatal(err)
	}
	p.write("secret.env", "A=2\n")
	out, err := p.run(func(es []files.Entry) error { return p.eng.Status(es, StatusOptions{}) })
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"FILE", "secret.env  1     alice       modified   ok", "secret.yaml  1     alice       present    ok"} {
		if !strings.Contains(strings.Join(strings.Fields(out), " "), strings.Join(strings.Fields(want), " ")) {
			t.Errorf("status missing %q:\n%s", want, out)
		}
	}
}

// A rule naming an exact plaintext must still manage it in a fresh clone
// where only the encrypted file exists.
func TestExactRuleWithOnlyEncryptedFile(t *testing.T) {
	alice := testutil.NewIdentity(t)
	testutil.UseIdentities(t, alice)
	cfg := "recipients:\n  alice: { age: " + alice.Recipient + " }\n" +
		"rules:\n  - files: [\"app/secret.yaml\", \"app/htpasswd\"]\n    recipients: [alice]\n"
	p := newProject(t, cfg, map[string]string{"app/secret.yaml": secretYAML, "app/htpasswd": "u:h"})
	if _, err := p.run(p.encrypt); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"app/secret.yaml", "app/htpasswd"} {
		if err := os.Remove(filepath.Join(p.root, f)); err != nil {
			t.Fatal(err)
		}
	}
	out, err := p.run(func(es []files.Entry) error { return p.eng.Decrypt(es, DecryptOptions{}) })
	if err != nil || !strings.Contains(out, " app/htpasswd    | 1 + (new)\n") || !strings.Contains(out, "2 files changed") {
		t.Fatalf("decrypt: %v\n%s", err, out)
	}
}

// Removing a recipient must rotate files even when no plaintext is present.
func TestRotateWithoutPlaintext(t *testing.T) {
	alice, bob := testutil.NewIdentity(t), testutil.NewIdentity(t)
	testutil.UseIdentities(t, alice)
	p := newProject(t, configFor(alice, bob), map[string]string{"secret.yaml": secretYAML})
	if _, err := p.run(p.encrypt); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(p.root, "secret.yaml")); err != nil {
		t.Fatal(err)
	}
	p.write("sopsman.yml", configFor(alice))
	p.reload()
	out, err := p.run(p.encrypt)
	if err != nil || !strings.Contains(out, " secret.yaml | 0 (rotated -") || strings.Contains(p.read("secret.enc.yaml"), bob.Recipient) {
		t.Fatalf("rotate without plaintext: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(p.root, "secret.yaml")); err == nil {
		t.Fatal("rotation must not write a plaintext")
	}
	out, err = p.run(p.encrypt)
	if err != nil || out != "Nothing to do\n" {
		t.Fatalf("nothing to do without plaintext: %v\n%s", err, out)
	}
}

// The config file is never treated as a secret, even when a glob matches it.
func TestConfigFileNotManaged(t *testing.T) {
	alice := testutil.NewIdentity(t)
	testutil.UseIdentities(t, alice)
	cfg := "recipients:\n  alice: { age: " + alice.Recipient + " }\nrules:\n  - files: [\"*.yml\"]\n    recipients: [alice]\n"
	p := newProject(t, cfg, map[string]string{"app.yml": "a: 1\n"})
	es := p.entries()
	if len(es) != 1 || es[0].Plain != "app.yml" {
		t.Fatalf("entries = %+v", es)
	}
	if _, err := p.eng.Entries(p.root, []string{"nothing-here"}); err == nil {
		t.Fatal("expected an error when path arguments match no managed file")
	}
}

// Git hooks export GIT_DIR; check must still see a force-added plaintext when
// the config lives in a subdirectory of the repository.
func TestCheckInsideGitHook(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	alice := testutil.NewIdentity(t)
	testutil.UseIdentities(t, alice)
	repo := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run("init", "-q")
	p := &project{t: t, root: filepath.Join(repo, "infra")}
	p.write("sopsman.yml", configFor(alice))
	p.write(".gitignore", "secret.*\n!*.enc.*\n")
	p.write("secret.yaml", secretYAML)
	p.reload()
	if _, err := p.run(p.encrypt); err != nil {
		t.Fatal(err)
	}
	run("add", "-f", "infra/secret.yaml")

	t.Setenv("GIT_DIR", filepath.Join(repo, ".git"))
	out, err := p.run(p.check)
	if !errors.Is(err, ErrFailed) || !strings.Contains(out, "plaintext is tracked by git") {
		t.Fatalf("check in hook env: %v\n%s", err, out)
	}
}

// A plaintext older than a differing encrypted file must not revert it.
func TestEncryptRefusesStalePlaintext(t *testing.T) {
	alice := testutil.NewIdentity(t)
	testutil.UseIdentities(t, alice)
	p := newProject(t, configFor(alice), map[string]string{"secret.yaml": "v: 1\n"})
	if _, err := p.run(p.encrypt); err != nil {
		t.Fatal(err)
	}
	// A teammate encrypts v2 later; our plaintext still holds v1 and is older.
	plainPath := filepath.Join(p.root, "secret.yaml")
	past := time.Now().Add(-time.Hour)
	p.write("secret.yaml", "v: 2\n")
	if _, err := p.run(p.encrypt); err != nil {
		t.Fatal(err)
	}
	newer := p.read("secret.enc.yaml")
	p.write("secret.yaml", "v: 1\n")
	if err := os.Chtimes(plainPath, past, past); err != nil {
		t.Fatal(err)
	}

	out, err := p.run(p.encrypt)
	if !errors.Is(err, ErrFailed) || !strings.Contains(out, "encrypted file is newer than your plaintext") || p.read("secret.enc.yaml") != newer {
		t.Fatalf("stale plaintext: %v\n%s", err, out)
	}
	out, err = p.run(func(es []files.Entry) error { return p.eng.Encrypt(es, EncryptOptions{Force: true}) })
	if err != nil || !strings.Contains(out, " secret.yaml | 2 +-\n") {
		t.Fatalf("force: %v\n%s", err, out)
	}
	// An edit made after the latest encryption is not stale.
	p.write("secret.yaml", "v: 3\n")
	if out, err := p.run(p.encrypt); err != nil || !strings.Contains(out, "1 file changed") {
		t.Fatalf("fresh edit: %v\n%s", err, out)
	}
}

// Status filters judge a recipient by the encrypted file's key stanzas, which
// lag behind a config change until the next encrypt.
func TestStatusFiltersAndJSON(t *testing.T) {
	alice, bob := testutil.NewIdentity(t), testutil.NewIdentity(t)
	testutil.UseIdentities(t, alice)
	cfg := func(aRecipients string) string {
		return "recipients:\n  alice: { age: " + alice.Recipient + " }\n  bob: { age: " + bob.Recipient + " }\n" +
			"rules:\n" +
			"  - files: [\"a/*\"]\n    recipients: [" + aRecipients + "]\n" +
			"  - files: [\"d/*\"]\n    recipients: [bob]\n" +
			"  - files: [\"**/secret*.*\"]\n    recipients: [alice]\n"
	}
	p := newProject(t, cfg("alice"), map[string]string{
		"a/secret.yaml": secretYAML, "b/secret.yaml": secretYAML, "d/secret.yaml": secretYAML,
	})
	if _, err := p.run(p.encrypt); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(p.root, "d/secret.yaml")); err != nil {
		t.Fatal(err)
	}
	p.write("c/secret.yaml", secretYAML)
	p.write("sopsman.yml", cfg("alice, bob"))
	p.reload()

	status := func(opts StatusOptions) (string, error) {
		return p.run(func(es []files.Entry) error { return p.eng.Status(es, opts) })
	}
	paths := func(opts StatusOptions) []string {
		t.Helper()
		opts.JSON = true
		out, err := status(opts)
		if err != nil {
			t.Fatalf("status %+v: %v\n%s", opts, err, out)
		}
		var doc struct {
			Version int `json:"version"`
			Files   []struct {
				Path string `json:"path"`
			} `json:"files"`
		}
		if err := json.Unmarshal([]byte(out), &doc); err != nil || doc.Version != 1 || doc.Files == nil {
			t.Fatalf("status %+v: invalid JSON (%v):\n%s", opts, err, out)
		}
		got := []string{}
		for _, f := range doc.Files {
			got = append(got, f.Path)
		}
		return got
	}
	for _, tc := range []struct {
		opts StatusOptions
		want []string
	}{
		{StatusOptions{}, []string{"a/secret.yaml", "b/secret.yaml", "c/secret.yaml", "d/secret.yaml"}},
		{StatusOptions{Recipient: "bob"}, []string{"d/secret.yaml"}},
		{StatusOptions{Recipient: "alice"}, []string{"a/secret.yaml", "b/secret.yaml", "c/secret.yaml"}},
		{StatusOptions{Decryptable: true}, []string{"a/secret.yaml", "b/secret.yaml"}},
		{StatusOptions{Problems: true}, []string{"a/secret.yaml", "c/secret.yaml"}},
		{StatusOptions{Problems: true, Decryptable: true}, []string{"a/secret.yaml"}},
		{StatusOptions{Recipient: "bob", Decryptable: true}, []string{}},
	} {
		if got := paths(tc.opts); !slices.Equal(got, tc.want) {
			t.Errorf("status %+v = %v, want %v", tc.opts, got, tc.want)
		}
	}

	out, err := status(StatusOptions{JSON: true})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "hunter2") || strings.Contains(out, "abc") {
		t.Fatalf("JSON must not contain secret values:\n%s", out)
	}
	var doc struct {
		Files []map[string]any `json:"files"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	a, c := doc.Files[0], doc.Files[2]
	if a["encrypted_path"] != "a/secret.enc.yaml" || a["rule"] != 1.0 || a["plaintext"] != "present" ||
		a["encrypted"] != "stale recipients +bob" || a["decrypt"] != "yes" ||
		fmt.Sprint(a["recipients"]) != "[alice bob]" || fmt.Sprint(a["encrypted_recipients"]) != "[alice]" {
		t.Errorf("a/secret.yaml: %v", a)
	}
	if _, ok := c["encrypted_recipients"]; ok || c["encrypted"] != "missing" || c["decrypt"] != "-" {
		t.Errorf("c/secret.yaml: %v", c)
	}
	if _, ok := a["error"]; ok {
		t.Errorf("error must be omitted when unset: %v", a)
	}

	p.write("e/secret.enc.yaml", "not: [valid sops\n")
	out, err = status(StatusOptions{JSON: true, Problems: true})
	if err != nil {
		t.Fatal(err)
	}
	var broken struct {
		Files []map[string]any `json:"files"`
	}
	if err := json.Unmarshal([]byte(out), &broken); err != nil || len(broken.Files) != 3 {
		t.Fatalf("problems with an unreadable encrypted file: %v\n%s", err, out)
	}
	if e := broken.Files[2]; e["path"] != "e/secret.yaml" || e["encrypted"] != "unknown" || e["decrypt"] != "error" || e["error"] == nil {
		t.Errorf("unreadable encrypted file: %v", e)
	} else if _, ok := e["encrypted_recipients"]; ok {
		t.Errorf("encrypted_recipients must be omitted when the metadata is unreadable: %v", e)
	}
	if err := os.Remove(filepath.Join(p.root, "e/secret.enc.yaml")); err != nil {
		t.Fatal(err)
	}

	out, err = status(StatusOptions{Problems: true})
	if err != nil || !strings.HasPrefix(out, "FILE") || strings.Count(out, "\n") != 3 {
		t.Fatalf("table with filter: %v\n%s", err, out)
	}
	if _, err := status(StatusOptions{Recipient: "mallory"}); err == nil || !strings.Contains(err.Error(), `"mallory"`) {
		t.Fatalf("unknown recipient: %v", err)
	}
}

// An encrypted file hidden by .gitignore is never committed; check must say
// so before the first encrypt, and stop once the file is tracked.
func TestCheckGitignoredEncryptedFile(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	alice := testutil.NewIdentity(t)
	testutil.UseIdentities(t, alice)
	p := newProject(t, configFor(alice), map[string]string{
		".gitignore":  "secret*\n",
		"secret.yaml": secretYAML,
	})
	gitCmd := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", p.root}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	gitCmd("init", "-q")
	const msg = "secret.enc.yaml (encrypted file is gitignored; it will not be committed)"

	out, err := p.run(p.check)
	if !errors.Is(err, ErrFailed) || !strings.Contains(out, msg) {
		t.Fatalf("before encrypt: %v\n%s", err, out)
	}
	if _, err := p.run(p.encrypt); err != nil {
		t.Fatal(err)
	}
	out, err = p.run(p.check)
	if !errors.Is(err, ErrFailed) || !strings.Contains(out, msg) || !strings.HasSuffix(out, "1 files checked, 1 problems\n") {
		t.Fatalf("after encrypt: %v\n%s", err, out)
	}
	gitCmd("add", "-f", "secret.enc.yaml")
	if out, err := p.run(p.check); err != nil {
		t.Fatalf("tracked encrypted file: %v\n%s", err, out)
	}
}

func TestCheckRuleWarnings(t *testing.T) {
	alice := testutil.NewIdentity(t)
	testutil.UseIdentities(t, alice)
	cfg := "recipients:\n  alice: { age: " + alice.Recipient + " }\n" +
		"rules:\n" +
		"  - files: [\"a/**/secret*.*\"]\n    recipients: [alice]\n" +
		"  - files: [\"b/**/secret*.*\"]\n    recipients: [alice]\n" +
		"  - files: [\"a/x/*\", \"b/*\"]\n    recipients: [alice]\n" +
		"  - files: [\"c/**/sercet*.*\"]\n    recipients: [alice]\n" +
		"  - files: [\"a/x/secret.enc.yaml\"]\n    recipients: [alice]\n"
	p := newProject(t, cfg, map[string]string{"a/x/secret.yaml": secretYAML, "b/secret.yaml": secretYAML})
	if _, err := p.run(p.encrypt); err != nil {
		t.Fatal(err)
	}
	out, err := p.run(p.check)
	want := "  warning    rule 3 is never used: its files all match rules 1, 2 first\n" +
		"  warning    rule 4 matches no file\n" +
		"  warning    rule 5 is never used: its files all match rule 1 first\n" +
		"2 files checked, 0 problems, 3 warnings\n"
	if err != nil || out != want {
		t.Fatalf("rule warnings: %v\n%s", err, out)
	}
	out, err = p.run(func(es []files.Entry) error { return p.eng.Check(es, CheckOptions{}) })
	if err != nil || out != "2 files checked, 0 problems\n" {
		t.Fatalf("without rule warnings: %v\n%s", err, out)
	}
}

func (p *project) exists(name string) bool {
	_, err := os.Stat(filepath.Join(p.root, name))
	return err == nil
}

// clean runs Clean narrowed to paths, or on every entry when none are given.
func (p *project) clean(paths ...string) (string, error) {
	p.t.Helper()
	es, err := p.eng.Entries(p.root, paths)
	if err != nil {
		p.t.Fatal(err)
	}
	p.out.Reset()
	err = p.eng.Clean(es)
	return p.out.String(), err
}

// Clean deletes a plaintext only when nothing would be lost; every keep
// condition is covered here.
func TestClean(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	alice, bob := testutil.NewIdentity(t), testutil.NewIdentity(t)
	testutil.UseIdentities(t, alice)
	cfg := "recipients:\n  alice: { age: " + alice.Recipient + " }\n  bob: { age: " + bob.Recipient + " }\n" +
		"rules:\n  - files: [\"bob/*\"]\n    recipients: [bob]\n  - files: [\"**/secret*.*\"]\n    recipients: [alice]\n"
	p := newProject(t, cfg, map[string]string{
		"synced/secret.yaml":    secretYAML,
		"formatted/secret.yaml": "token:    abc\npassword:   hunter2\n",
		"modified/secret.yaml":  secretYAML,
		"comment/secret.ini":    "[s]\nk = v\n",
		"bob/secret.yaml":       secretYAML,
	})
	if out, err := exec.Command("git", "-C", p.root, "init", "-q").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
	if out, err := p.run(p.encrypt); err != nil {
		t.Fatalf("encrypt: %v\n%s", err, out)
	}
	p.write("modified/secret.yaml", "token: changed\n")
	p.write("comment/secret.ini", "; rotate yearly\n[s]\nk = v\n")
	p.write("new/secret.yaml", secretYAML)
	baseline := filepath.Join(p.root, ".git", "sopsman", "baseline.json")
	synced := filepath.Join(p.root, "synced", "secret.yaml")
	if data, _ := os.ReadFile(baseline); !strings.Contains(string(data), synced) {
		t.Fatalf("baseline should record %s:\n%s", synced, data)
	}

	// Narrowed to one path, only that plaintext is considered.
	out, err := p.clean("synced")
	if err != nil || out != "  removed    synced/secret.yaml\n1 removed, 0 kept\n" {
		t.Fatalf("clean synced: %v\n%s", err, out)
	}
	if data, _ := os.ReadFile(baseline); strings.Contains(string(data), synced) {
		t.Fatalf("baseline still records a removed plaintext:\n%s", data)
	}
	// Nothing left to remove is success.
	if out, err := p.clean("synced"); err != nil || out != "0 removed, 0 kept\n" {
		t.Fatalf("clean without plaintext: %v\n%s", err, out)
	}

	out, err = p.clean()
	if !errors.Is(err, ErrFailed) {
		t.Fatalf("clean must fail when a plaintext is kept: %v\n%s", err, out)
	}
	for _, want := range []string{
		"  kept       bob/secret.yaml (no key; cannot verify)\n",
		"  kept       comment/secret.ini (",
		// Formatting is not stored in the encrypted file, even though
		// encrypt recorded these bytes in the baseline.
		"  kept       formatted/secret.yaml (formatting differs; run decrypt)\n",
		"  kept       modified/secret.yaml (modified; run encrypt or decrypt)\n",
		"  kept       new/secret.yaml (not encrypted; run encrypt)\n",
		"0 removed, 5 kept\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("clean output missing %q:\n%s", want, out)
		}
	}
	for name, want := range map[string]bool{
		"formatted/secret.yaml": true, "bob/secret.yaml": true, "comment/secret.ini": true,
		"modified/secret.yaml": true, "new/secret.yaml": true,
	} {
		if p.exists(name) != want {
			t.Errorf("%s: exists = %v, want %v", name, !want, want)
		}
	}
	if p.read("comment/secret.ini") != "; rotate yearly\n[s]\nk = v\n" {
		t.Error("a kept plaintext must not change")
	}

	out, err = p.run(func(es []files.Entry) error { return p.eng.Decrypt(es, DecryptOptions{Force: true}) })
	if err != nil || !strings.Contains(out, " synced/secret.yaml    | 2 ++ (new)") {
		t.Fatalf("decrypt after clean: %v\n%s", err, out)
	}
	if p.read("synced/secret.yaml") != secretYAML {
		t.Fatal("decrypt must restore the removed plaintext")
	}
}

// Outside git, clean behaves the same: only byte-identical plaintexts go.
func TestCleanOutsideGit(t *testing.T) {
	alice := testutil.NewIdentity(t)
	testutil.UseIdentities(t, alice)
	p := newProject(t, configFor(alice), map[string]string{
		"a/secret.yaml": "token:    abc\npassword:   hunter2\n",
		"b/secret.yaml": secretYAML,
	})
	if out, err := p.run(p.encrypt); err != nil {
		t.Fatalf("encrypt: %v\n%s", err, out)
	}
	out, err := p.clean()
	want := "  kept       a/secret.yaml (formatting differs; run decrypt)\n  removed    b/secret.yaml\n1 removed, 1 kept\n"
	if !errors.Is(err, ErrFailed) || out != want || !p.exists("a/secret.yaml") || p.exists("b/secret.yaml") {
		t.Fatalf("clean outside git: %v\n%s", err, out)
	}
}
