package cli

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sun-asterisk-research/sopsman/internal/testutil"
)

func setupProject(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, c := range files {
		full := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(root)
	return root
}

func run(t *testing.T, args ...string) (string, int) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Execute(args, strings.NewReader(""), &out, &errOut)
	return out.String() + errOut.String(), code
}

func TestCLI(t *testing.T) {
	alice, bob := testutil.NewIdentity(t), testutil.NewIdentity(t)
	testutil.UseIdentities(t, alice)
	root := setupProject(t, map[string]string{
		"sopsman.yml": "recipients:\n  alice: { age: " + alice.Recipient + " }\n" +
			"groups:\n  team: [alice]\n" +
			"rules:\n  - files: [\"**/secret.*\"]\n    recipients: [team]\n",
		"a/secret.yaml": "k: v\n",
		"b/secret.json": "{\"k\": \"v\"}\n",
	})

	if out, code := run(t, "encrypt", "a"); code != 0 || !strings.Contains(out, " a/secret.yaml | 1 + (new)") || strings.Contains(out, "b/secret.json") {
		t.Fatalf("encrypt a: %d\n%s", code, out)
	}
	if out, code := run(t, "check"); code != 1 || !strings.Contains(out, "b/secret.json (not encrypted)") {
		t.Fatalf("check: %d\n%s", code, out)
	}
	if out, code := run(t, "encrypt"); code != 0 || !strings.Contains(out, " b/secret.json | 3 +++ (new)") {
		t.Fatalf("encrypt all: %d\n%s", code, out)
	}

	if out, code := run(t, "recipient", "add", "bob", "--age", bob.Recipient, "-g", "team"); code != 0 {
		t.Fatalf("recipient add: %d\n%s", code, out)
	}
	if out, code := run(t, "encrypt"); code != 0 || strings.Count(out, "(rekeyed +bob)") != 2 {
		t.Fatalf("encrypt after add: %d\n%s", code, out)
	}
	if out, code := run(t, "recipient", "add", "eve", "--age", "not-a-key"); code != 1 || !strings.Contains(out, "invalid key") {
		t.Fatalf("recipient add with invalid key: %d\n%s", code, out)
	}
	if out, code := run(t, "recipient", "remove", "bob"); code != 0 {
		t.Fatalf("recipient remove: %d\n%s", code, out)
	}
	if out, code := run(t, "encrypt"); code != 0 || strings.Count(out, "| 0 (rotated -") != 2 {
		t.Fatalf("encrypt after remove: %d\n%s", code, out)
	}

	if err := os.WriteFile(filepath.Join(root, "a/secret.yaml"), []byte("k: local\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, code := run(t, "decrypt", "--ask"); code != 1 || !strings.Contains(out, "local changes not overwritten") {
		t.Fatalf("decrypt --ask conflict: %d\n%s", code, out)
	}
	cfg := filepath.Join(root, "sopsman.yml")
	orig, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, append(orig, "decrypt: { ask: true }\n"...), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, code := run(t, "decrypt"); code != 1 || !strings.Contains(out, "local changes not overwritten") {
		t.Fatalf("decrypt.ask conflict: %d\n%s", code, out)
	}
	if out, code := run(t, "decrypt", "--ask=false"); code != 0 || !strings.Contains(out, "a/secret.yaml | 2 +-") {
		t.Fatalf("--ask=false overrides config: %d\n%s", code, out)
	}
	if err := os.WriteFile(filepath.Join(root, "a/secret.yaml"), []byte("k: local\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, code := run(t, "decrypt", "--force"); code != 0 {
		t.Fatalf("decrypt --force: %d\n%s", code, out)
	}
	if out, code := run(t, "status"); code != 0 || !strings.Contains(out, "a/secret.yaml") {
		t.Fatalf("status: %d\n%s", code, out)
	}
	if out, code := run(t, "encrypt", "/outside"); code != 1 || !strings.Contains(out, "outside the config directory") {
		t.Fatalf("outside path: %d\n%s", code, out)
	}
}

// TestSopsCLICompatibility guards the invariants that make sopsman a drop-in
// for files written by the sops CLI with `--indent 2`: such files are reported
// unchanged, and sopsman decrypts them byte for byte like `sops --decrypt`.
func TestSopsCLICompatibility(t *testing.T) {
	sops, err := exec.LookPath("sops")
	if err != nil {
		t.Skip("sops binary not installed")
	}
	alice := testutil.NewIdentity(t)
	testutil.UseIdentities(t, alice)
	plain := map[string]string{
		"secret.yaml":   "# comment\na: 1\nlist:\n  - x\n  - x\nnested:\n  b: true\n",
		"secret.json":   "{\n  \"a\": \"b\"\n}\n",
		"secret.env":    "A=b\n",
		"secret.ini":    "[s]\nk = v\n",
		"secret.txt":    "no trailing newline",
		"secret.tfvars": "x = \"y\"\n",
	}
	files := map[string]string{
		"sopsman.yml": "recipients:\n  alice: { age: " + alice.Recipient + " }\n" +
			"rules:\n  - files: [\"secret.*\"]\n    recipients: [alice]\n",
	}
	for k, v := range plain {
		files[k] = v
	}
	root := setupProject(t, files)
	for name := range plain {
		ext := filepath.Ext(name)
		enc := strings.TrimSuffix(name, ext) + ".enc" + ext
		args := []string{"--encrypt", "--indent", "2", "--age", alice.Recipient}
		if ext == ".txt" || ext == ".tfvars" {
			args = append(args, "--input-type", "binary", "--output-type", "binary")
		}
		out, err := exec.Command(sops, append(args, filepath.Join(root, name))...).Output()
		if err != nil {
			t.Fatalf("sops encrypt %s: %v", name, err)
		}
		if err := os.WriteFile(filepath.Join(root, enc), out, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	out, code := run(t, "encrypt")
	if code != 0 || out != fmt.Sprintf("Up to date (%d files)\n", len(plain)) {
		t.Fatalf("files written by the sops CLI should be unchanged: %d\n%s", code, out)
	}

	for name := range plain {
		if err := os.Remove(filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
	}
	if out, code := run(t, "decrypt"); code != 0 {
		t.Fatalf("decrypt: %d\n%s", code, out)
	}
	for name := range plain {
		ext := filepath.Ext(name)
		enc := strings.TrimSuffix(name, ext) + ".enc" + ext
		want, err := exec.Command(sops, "--decrypt", "--indent", "2", filepath.Join(root, enc)).Output()
		if err != nil {
			t.Fatalf("sops decrypt %s: %v", enc, err)
		}
		got, _ := os.ReadFile(filepath.Join(root, name))
		if !bytes.Equal(got, want) {
			t.Errorf("%s: sopsman decrypt differs from sops --decrypt:\n%q\n%q", name, got, want)
		}
	}
}

// With --json, stdout must stay a single JSON document even when no managed
// file is found.
func TestStatusJSONKeepsStdoutParseable(t *testing.T) {
	alice := testutil.NewIdentity(t)
	testutil.UseIdentities(t, alice)
	setupProject(t, map[string]string{
		"sopsman.yml": "recipients:\n  alice: { age: " + alice.Recipient + " }\n" +
			"rules:\n  - files: [\"**/secret.*\"]\n    recipients: [alice]\n",
	})
	var out, errOut bytes.Buffer
	code := Execute([]string{"status", "--json"}, strings.NewReader(""), &out, &errOut)
	if code != 0 || out.String() != "{\n  \"version\": 1,\n  \"files\": []\n}\n" || !strings.Contains(errOut.String(), "no managed files found") {
		t.Fatalf("status --json: %d\nstdout:\n%s\nstderr:\n%s", code, out.String(), errOut.String())
	}
	if out, code := run(t, "status", "--recipient", "nobody"); code != 1 || !strings.Contains(out, `unknown recipient "nobody"`) {
		t.Fatalf("status --recipient nobody: %d\n%s", code, out)
	}
}

func TestMatch(t *testing.T) {
	alice, bob := testutil.NewIdentity(t), testutil.NewIdentity(t)
	root := setupProject(t, map[string]string{
		"sopsman.yml": "recipients:\n  alice: { age: " + alice.Recipient + " }\n  bob: { age: " + bob.Recipient + " }\n" +
			"groups:\n  team: [alice, bob]\n" +
			"rules:\n" +
			"  - files: [\"*.yml\", \"{apps,infra}/production/**/secret*.*\"]\n    recipients: [team]\n" +
			"  - files: [\"apps/**/secret*.yaml\"]\n    recipients: [alice]\n" +
			"  - files: [\"apps/production/web/*\"]\n    recipients: [bob]\n",
		"apps/production/web/secret.yaml": "k: v\n",
	})

	out, code := run(t, "match", "apps/production/web/secret.yaml")
	want := "apps/production/web/secret.yaml\n" +
		"  rule 1  {apps,infra}/production/**/secret*.*\n" +
		"  encrypted as apps/production/web/secret.enc.yaml\n" +
		"  recipients alice, bob\n" +
		"  also matches rules 2, 3 (not used: rule 1 comes first)\n"
	if code != 0 || out != want {
		t.Fatalf("match: %d\n%s", code, out)
	}

	// An encrypted name that does not exist yet, given from a subdirectory.
	t.Chdir(filepath.Join(root, "apps"))
	out, code = run(t, "match", "staging/secret.enc.yaml")
	want = "apps/staging/secret.yaml\n" +
		"  rule 2  apps/**/secret*.yaml\n" +
		"  encrypted as apps/staging/secret.enc.yaml\n" +
		"  recipients alice\n"
	if code != 0 || out != want {
		t.Fatalf("match encrypted path: %d\n%s", code, out)
	}

	out, code = run(t, "match", "staging/secret.yaml", "dev/foo.yaml")
	if code != 1 || !strings.HasSuffix(out, "apps/dev/foo.yaml\n  no rule matches\n") || !strings.Contains(out, "rule 2") {
		t.Fatalf("match with an unmanaged path: %d\n%s", code, out)
	}
	if out, code := run(t, "match", "../sopsman.yml"); code != 1 || out != "sopsman.yml\n  not managed (config file)\n" {
		t.Fatalf("match config file: %d\n%s", code, out)
	}
	if out, code := run(t, "match", "../sopsman.enc.yml"); code != 1 || !strings.Contains(out, "not managed (config file)") {
		t.Fatalf("match encrypted config name: %d\n%s", code, out)
	}
	if out, code := run(t, "match", "../.git/production/x/secret.yaml"); code != 1 || !strings.Contains(out, "not managed (inside .git)") {
		t.Fatalf("match inside .git: %d\n%s", code, out)
	}
	if out, code := run(t, "match", "/elsewhere/secret.yaml"); code != 1 || !strings.Contains(out, "outside the config directory") {
		t.Fatalf("match outside root: %d\n%s", code, out)
	}
	if out, code := run(t, "match"); code != 1 {
		t.Fatalf("match without paths: %d\n%s", code, out)
	}
}

// Rule warnings need the whole tree, so check skips them for narrowed paths.
func TestCheckRuleWarningsOnlyWithoutPaths(t *testing.T) {
	alice := testutil.NewIdentity(t)
	testutil.UseIdentities(t, alice)
	setupProject(t, map[string]string{
		"sopsman.yml": "recipients:\n  alice: { age: " + alice.Recipient + " }\n" +
			"rules:\n  - files: [\"a/*\"]\n    recipients: [alice]\n  - files: [\"typo/*\"]\n    recipients: [alice]\n",
		"a/secret.yaml": "k: v\n",
	})
	if out, code := run(t, "encrypt"); code != 0 {
		t.Fatalf("encrypt: %d\n%s", code, out)
	}
	if out, code := run(t, "check"); code != 0 || !strings.Contains(out, "rule 2 matches no file") || !strings.HasSuffix(out, ", 1 warning\n") {
		t.Fatalf("check: %d\n%s", code, out)
	}
	if out, code := run(t, "check", "a"); code != 0 || strings.Contains(out, "warning") {
		t.Fatalf("check a: %d\n%s", code, out)
	}
}

// Replacing a recipient's key keeps its access: the next encrypt, run by
// someone who can still decrypt, rotates the files to the new key.
func TestRecipientSetRotatesToNewKey(t *testing.T) {
	alice, newAlice, bob := testutil.NewIdentity(t), testutil.NewIdentity(t), testutil.NewIdentity(t)
	testutil.UseIdentities(t, bob)
	root := setupProject(t, map[string]string{
		"sopsman.yml": "recipients:\n  alice: { age: " + alice.Recipient + " }\n  bob: { age: " + bob.Recipient + " }\n" +
			"groups:\n  team: [alice, bob]\n" +
			"rules:\n  - files: [\"**/secret.*\"]\n    recipients: [team]\n",
		"a/secret.yaml": "k: v\n",
	})
	if out, code := run(t, "encrypt"); code != 0 {
		t.Fatalf("encrypt: %d\n%s", code, out)
	}
	if out, code := run(t, "recipient", "set", "alice", "--age", newAlice.Recipient); code != 0 || !strings.Contains(out, "replaced the keys of recipient alice") {
		t.Fatalf("recipient set: %d\n%s", code, out)
	}
	oldID := alice.Recipient[:7] + "…" + alice.Recipient[len(alice.Recipient)-3:]
	if out, code := run(t, "check"); code != 1 || !strings.Contains(out, "stale recipients +alice -"+oldID+")") {
		t.Fatalf("check after set: %d\n%s", code, out)
	}
	if out, code := run(t, "encrypt"); code != 0 || !strings.Contains(out, "(rotated +alice -"+oldID+")") {
		t.Fatalf("encrypt after set: %d\n%s", code, out)
	}
	if err := os.Remove(filepath.Join(root, "a/secret.yaml")); err != nil {
		t.Fatal(err)
	}
	testutil.UseIdentities(t, alice)
	if out, code := run(t, "decrypt", "-v"); code != 0 || !strings.Contains(out, "skipped    a/secret.yaml (no key") {
		t.Fatalf("old key must not decrypt: %d\n%s", code, out)
	}
	testutil.UseIdentities(t, newAlice)
	if out, code := run(t, "decrypt"); code != 0 || !strings.Contains(out, "a/secret.yaml | 1 + (new)") {
		t.Fatalf("new key must decrypt: %d\n%s", code, out)
	}
	if out, code := run(t, "recipient", "set", "carol", "--age", newAlice.Recipient); code != 1 || !strings.Contains(out, `recipient "carol" does not exist`) {
		t.Fatalf("set unknown recipient: %d\n%s", code, out)
	}
	if out, code := run(t, "recipient", "set", "alice"); code != 1 || !strings.Contains(out, "no keys") {
		t.Fatalf("set without keys: %d\n%s", code, out)
	}
	if out, code := run(t, "recipient", "set", "alice", "--age", "bogus"); code != 1 || !strings.Contains(out, "invalid key") {
		t.Fatalf("set invalid key: %d\n%s", code, out)
	}
}
