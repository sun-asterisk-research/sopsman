# sopsman

sopsman manages sops-encrypted secret files declared in `sopsman.yml`. It is a
single Go binary that embeds [sops](https://github.com/getsops/sops), so the
`sops` CLI does not need to be installed.

- `encrypt` rewrites an `.enc` file only when its content, recipients or
  options changed, and keeps the ciphertext of unchanged values, so git diffs
  show only what changed.
- `decrypt` decrypts only the files you have a key for and, in a git
  repository, never silently overwrites local edits.

## Install

Download a binary for Linux or macOS (amd64 or arm64) from the
[releases page](https://github.com/sun-asterisk-research/sopsman/releases).
Each release has a `checksums.txt` with the SHA-256 checksums of its binaries.
Or build from source:

```sh
CGO_ENABLED=0 go install github.com/sun-asterisk-research/sopsman@latest
```

## Configuration

Place `sopsman.yml` at the root of the tree it manages. Commands search for it
upward from the current directory; `--config` overrides that. Rule globs are
relative to the config's directory.

```yaml
recipients:
  alice: { age: age1... }
  bob:
    age: age1...
    pgp: 85D77543B3D624B63CEA9E6DBC17301B491B3F21
  fluxcd-production: { age: age1... }
  ci: { kms: "arn:aws:kms:eu-west-1:111111111111:key/..." }

groups:                          # groups may contain recipients or groups
  operators: [alice, bob]
  prod: [operators, fluxcd-production]

rules:                           # the first rule matching a file wins
  - files: ["{apps,infrastructure}/production/**/{secret,values}*.*"]
    recipients: [prod]
  - files: ["apps/**/secret*.yaml"]
    recipients: [operators, ci]
    encrypted_regex: ^(data|stringData)$
```

**Recipients.** Each recipient has one or more keys. Supported key types:
`age`, `pgp`, `kms`, `gcp_kms`, `azure_kv`, `hc_vault`, `hckms`. A key type
takes either a string (comma-separated values allowed) or a list.

**Rules.** `files` lists [doublestar](https://github.com/bmatcuk/doublestar)
globs (`**`, `{a,b}`, `[...]`). A rule matches a secret if a glob matches
either its plaintext path or its encrypted path, so a rule naming
`app/secret.yaml` also manages a fresh clone that has only
`app/secret.enc.yaml`. Rules may set one sops option:
`encrypted_regex`, `unencrypted_regex`, `encrypted_suffix`,
`unencrypted_suffix`, `encrypted_comment_regex` or `unencrypted_comment_regex`.
They may also set `mac_only_encrypted: true`. Without an option, keys ending in
`_unencrypted` stay in cleartext, as with the sops CLI.

**File names.** `dir/secret.yaml` is encrypted to `dir/secret.enc.yaml`. A
file with no extension, such as `dir/htpasswd`, is encrypted to
`dir/htpasswd.enc`. Add the plaintext names to `.gitignore`; `sopsman check`
verifies that you did.

**Decrypt.** `decrypt: { ask: true }` makes `decrypt` ask before overwriting
any plaintext that differs from its encrypted file (see [decrypt](#decrypt)).

**Formats.** The format comes from the file extension only, exactly as in the
sops CLI, Flux and helm-secrets. `.yaml`/`.yml`, `.json`, `.env` and `.ini` are
encrypted value by value; every other file is encrypted as one binary blob. To
encrypt a structured file as a blob (for example a templated `values.yaml`
that is not valid YAML), rename it, for example to `values.yaml.tmpl`.

## Commands

Every command accepts paths (files or directories) that narrow it to the
matching secrets.

| Command | What it does |
|---|---|
| `sopsman encrypt [paths] [--force]` | Encrypts plaintexts whose content, recipients or options changed. |
| `sopsman decrypt [paths] [--force] [--ask]` | Decrypts every file you have a key for, writing plaintext with mode 0600. |
| `sopsman check [paths]` | Writes nothing; exits 1 on any problem (see below). |
| `sopsman status [paths] [--decryptable] [--recipient NAME] [--problems] [--json]` | Shows each file's rule, recipients, plaintext and encrypted state, and whether you can decrypt it (see [status](#status)). |
| `sopsman clean [paths]` | Deletes plaintexts whose content is safely held by their encrypted files (see [clean](#clean)). |
| `sopsman match PATH...` | Shows which rule manages each path, and why (see [match](#match)). |
| `sopsman recipient add NAME --age KEY [-g GROUP]...` | Adds a recipient to the config, and to the given groups. |
| `sopsman recipient set NAME --age KEY` | Replaces a recipient's keys, keeping its group and rule references. |
| `sopsman recipient remove NAME` | Removes a recipient and every reference to it. |

Global flags: `-c/--config`, `-j/--jobs` (concurrency, default 8),
`-v/--verbose` (also list up-to-date files and files skipped for lack of a
key, with full key errors), `--debug` (sops debug logs). Paths that match no
managed file are an error. The config file itself is never managed, even when
a glob matches it.

sops loads your keys separately for every file. With a passphrase-protected
age identity, `SOPS_AGE_KEY_CMD`, an age plugin or a hardware token, use
`-j 1` so that prompts and devices are used one file at a time.

Pin `azure_kv` keys to a version (`https://vault/keys/name/version`). Without
a version, every run asks Azure for the latest version, which needs
credentials even for `check`, and a new key version re-keys every file.

### Output of encrypt and decrypt

Both commands print their result like `git diff --stat`: one row per file they
wrote, with the number of plaintext lines inserted and deleted, then files that
need attention, then a summary. Up-to-date files and files you have no key
for are only counted in the summary; `-v` lists them too. On a terminal the bar is
colored, unless `NO_COLOR` is set.

```text
$ sopsman encrypt
 apps/production/loki/values.yaml | 2 +-
 apps/staging/web/secret.ini      | 6 ++++++ (new)
 apps/production/app/secret.env   | 0 (rekeyed +carol)
 tg/clusters/terraform.tfvars     | 0 (rotated -dave)
  warning    apps/staging/x/secret.yaml (plaintext present but no key; not encrypted)
4 files changed, 7 insertions(+), 1 deletion(-); 12 up to date
```

For encrypt the counts compare the normalized content of the encrypted file
before and after, so formatting of your plaintext does not count. For decrypt
they compare your local plaintext with the decrypted content written over it.
Only counts are printed, never secret content.

### encrypt

| Row | Meaning |
|---|---|
| `(new)` | No encrypted file existed. |
| no note | Content or options changed. The data key is kept, and unchanged values keep their ciphertext. |
| `(rekeyed +name)` | Recipients were only added. Only their key stanzas are added. |
| `(rotated -name)` | A recipient was removed. A new data key is generated so the removed recipient cannot read future versions. A key that belongs to no recipient any more, such as a replaced key, is shown abbreviated, for example `-age1qyq…x7k`. |
| `warning` | You have no key for the existing encrypted file, so your local plaintext was not encrypted. |
| `skipped` | The encrypted file was encrypted after your plaintext was last modified, and their contents differ. Typically you pulled a teammate's newer version. Run `sopsman decrypt` first, or `sopsman encrypt --force` to encrypt your plaintext anyway. The command exits 1. |

A file whose plaintext differs only in formatting is up to date. When nothing
was written, the summary reads `Up to date (N files)`. Files you have
no key for are skipped; the exit code is still 0. When the config's recipients
or options changed but the plaintext is absent, encrypt re-keys or rotates the
file from its decrypted content without writing a plaintext.

### decrypt

Each written plaintext is a row, marked `(new)` when no local file existed.
A local plaintext that differs from the encrypted content is either outdated
(typically you pulled a teammate's newer version) or holds edits you have not
encrypted yet. In a git repository, sopsman tells them apart: it records a
hash of every plaintext it writes, finds unchanged or encrypts, in
`sopsman/baseline.json` inside the git directory (per worktree, never
committed). A plaintext that still matches its record is outdated and is
replaced. Any other differing plaintext, including one with no record yet (for
example right after upgrading), may hold edits, so decrypt asks
`Conflict: <plaintext> - overwrite? [y]es / [n]o / [d]iff`. Without a terminal it skips the file and
exits 1; `--force` overwrites without asking.

Outside git there is no record, so differing plaintexts are overwritten.
`--ask`, or `decrypt.ask: true` in `sopsman.yml`, asks for every plaintext that
differs, in git or not; `--ask=false` overrides the config for one run. A
local file that differs only in formatting is always overwritten without
asking.

### check

Exits 1 when any of these is true:

- a plaintext has no encrypted file;
- an encrypted file's recipients or options do not match the config;
- a plaintext you can decrypt differs from its encrypted file;
- a plaintext path is tracked by git or not covered by `.gitignore`;
- an encrypted path is not tracked by git but is covered by `.gitignore`, so
  it would never be committed. This is reported before the first `encrypt`
  too. An encrypted file that is already tracked is still committed when it
  changes, so it is not reported.

Without path arguments, `check` also warns about rules that never apply:

```text
  warning    rule 4 matches no file
  warning    rule 3 is never used: its files all match rule 1 first
12 files checked, 0 problems, 2 warnings
```

Warnings do not change the exit code. They are skipped when paths are given,
because they need the whole tree. Use [`match`](#match) to see which rule a
path selects.

`check` also works in git hooks, including in linked worktrees. If git is
missing or fails, `check` prints a warning that the gitignore checks were
skipped.

CI usually has neither keys nor plaintexts. There, `check` still verifies
recipients, options and `.gitignore` coverage, because sops metadata is
readable without a key.

### status

Without flags, `status` lists every managed file in a table. Filter flags
narrow the list; when several are given, a file must pass all of them.

| Flag | Keeps files |
|---|---|
| `--decryptable` | you can decrypt with your keys. |
| `--recipient NAME` | NAME can decrypt, judged by the key stanzas in the encrypted file. After a config change that has not been encrypted yet, this differs from the config; files with no encrypted file use the config, and files whose encrypted file cannot be read are left out. An unknown NAME is an error. |
| `--problems` | with an error, a plaintext that was never encrypted, a stale encrypted file, or a plaintext that differs from its encrypted file. The git checks (tracked or not gitignored plaintexts) are in `check` only. |

`--json` prints one JSON document for scripts, with the same filters applied.
It never contains secret content.

```json
{
  "version": 1,
  "files": [
    {
      "path": "apps/production/web/secret.yaml",
      "encrypted_path": "apps/production/web/secret.enc.yaml",
      "rule": 1,
      "recipients": ["alice", "bob"],
      "encrypted_recipients": ["alice"],
      "plaintext": "present",
      "encrypted": "stale recipients +bob",
      "decrypt": "yes"
    }
  ]
}
```

- `rule` is 1-based. `recipients` come from the config;
  `encrypted_recipients` come from the encrypted file's metadata, with a key
  that belongs to no recipient shown as its key id. `encrypted_recipients` is
  omitted when there is no encrypted file or its metadata is unreadable.
- `plaintext` is `absent`, `present` or `modified` (differs from the
  encrypted content). `encrypted` is `missing`, `ok`, `stale ...` or
  `unknown` (the encrypted file exists but cannot be read). `decrypt` is
  `yes`, `no key`, `-` (no encrypted file) or `error`.
- `error` is present only for a file that could not be inspected, and holds
  the first line of the error.
- `files` is `[]` when the filters leave nothing. Path arguments that match
  no managed file are an error, as for every command. `version` changes only when a field
  is removed or changes meaning.

### clean

`clean` deletes plaintexts from disk when nothing would be lost, so fewer
secrets stay at rest. `decrypt` brings them back. A plaintext is deleted only
when its encrypted file decrypts with your keys and the plaintext is
byte-identical to the decrypted content. sops does not store formatting,
comment placement or YAML anchors, so a plaintext that differs only in those
is kept: run `decrypt` first if you do not need them.

```text
$ sopsman clean
  removed    apps/production/web/secret.yaml
  kept       apps/staging/web/secret.ini (modified; run encrypt or decrypt)
1 removed, 1 kept
```

| Kept because | Meaning |
|---|---|
| `not encrypted; run encrypt` | No encrypted file exists. |
| `modified; run encrypt or decrypt` | The plaintext's content differs from the encrypted file. |
| `formatting differs; run decrypt` | Only formatting, comments or anchors differ; they are not in the encrypted file. |
| `no key; cannot verify` | You cannot decrypt the encrypted file to compare. |

`clean` exits 1 when any plaintext is kept, and 0 when every plaintext was
removed or none was present. Like every command, it fails when path
arguments match no managed file.

### match

`match` explains how the rules treat each path, before you create the file
or when a rule does not behave as expected. A path may be a plaintext or an
encrypted name and need not exist. No file or key is read.

```text
$ sopsman match apps/production/web/secret.yaml apps/dev/foo.yaml
apps/production/web/secret.yaml
  rule 1  {apps,infrastructure}/production/**/{secret,values}*.*
  encrypted as apps/production/web/secret.enc.yaml
  recipients alice, bob, fluxcd-production
  also matches rule 2 (not used: rule 1 comes first)
apps/dev/foo.yaml
  no rule matches
```

It exits 1 when any path matches no rule, lies outside the config directory,
or is the config file itself.

### Changing recipients

```sh
sopsman recipient add carol --age age1... -g operators
sopsman encrypt     # adds carol's key stanza to every file she can now read
sopsman recipient remove dave
sopsman encrypt     # rotates the data key of every file dave could read
sopsman recipient set erin --age age1...
sopsman encrypt     # rotates every file erin can read to her new key
```

`recipient set` replaces a recipient's keys, for example after a lost laptop,
and keeps every group and rule that names the recipient. Removing and adding
the recipient again would drop those references.

Re-keying needs to decrypt each file, so run it as someone who can decrypt all
affected files. After `recipient set`, that is not the recipient: their new
key cannot read the files until someone else has run `encrypt`.

## Files written by other sops versions

When sopsman next rewrites a file written by an older sops version, the
metadata block may be reformatted once, for example by key-stanza field order
or by dropped empty key lists. The current sops CLI does the same; values are
not affected.

## Development

```sh
CGO_ENABLED=0 go test ./...          # unit, CLI and end-to-end tests
CGO_ENABLED=0 go test -short ./...   # skip the end-to-end suite
```

The end-to-end suite (`e2e/`) builds the binary and drives it against a
fixture project (`e2e/testdata/project`). The project has every supported
format, three generated age identities (two operators and a cluster key) and
real git repositories. It never reads your own keys or git config. When the
`sops` binary is installed, it also checks that sops decrypts sopsman's
output.

To publish a release, push a tag such as `v0.1.0`. The release workflow
(`.github/workflows/release.yml`) runs the tests, builds the binaries and
attaches them to a GitHub release with generated notes.
