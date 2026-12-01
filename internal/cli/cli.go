// Package cli wires sopsman's commands.
package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/getsops/sops/v3/logging"
	sopsversion "github.com/getsops/sops/v3/version"
	"github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/sun-asterisk-research/sopsman/internal/config"
	"github.com/sun-asterisk-research/sopsman/internal/engine"
	"github.com/sun-asterisk-research/sopsman/internal/files"
	"github.com/sun-asterisk-research/sopsman/internal/secret"
)

// Version is set at build time with -ldflags "-X .../internal/cli.Version=...".
var Version = "dev"

type globals struct {
	configPath string
	jobs       int
	verbose    bool
	debug      bool
}

// Execute runs the CLI and returns the process exit code.
func Execute(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	cmd := newRoot(stdin, stdout)
	cmd.SetArgs(args)
	cmd.SetOut(stdout)
	cmd.SetErr(stderr)
	if err := cmd.Execute(); err != nil {
		if !errors.Is(err, engine.ErrFailed) {
			fmt.Fprintln(stderr, "sopsman:", err)
		}
		return 1
	}
	return 0
}

func newRoot(stdin io.Reader, stdout io.Writer) *cobra.Command {
	g := &globals{}
	root := &cobra.Command{
		Use:           "sopsman",
		Short:         "Manage sops-encrypted secret files declared in sopsman.yml",
		Version:       fmt.Sprintf("%s (sops %s)", Version, sopsversion.Version),
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRun: func(*cobra.Command, []string) {
			level := logrus.ErrorLevel
			if g.debug {
				level = logrus.DebugLevel
			}
			logging.SetLevel(level)
		},
	}
	root.PersistentFlags().StringVarP(&g.configPath, "config", "c", "", "path to sopsman.yml (default: search upward from the current directory)")
	root.PersistentFlags().IntVarP(&g.jobs, "jobs", "j", 8, "number of files processed concurrently")
	root.PersistentFlags().BoolVarP(&g.verbose, "verbose", "v", false, "also list up-to-date files and files skipped for lack of a key, with full key errors")
	root.PersistentFlags().BoolVar(&g.debug, "debug", false, "show sops debug logs")

	var force, ask bool
	decrypt := &cobra.Command{
		Use:   "decrypt [paths...]",
		Short: "Decrypt every encrypted file you have a key for",
		Long: `Decrypt every encrypted file you have a key for, writing plaintext with mode 0600.
Files you have no key for are skipped. In a git repository, a plaintext you
edited since sopsman last wrote or encrypted it is not overwritten silently:
you are asked, and without a terminal the file is skipped and the command
fails, unless --force is given. A plaintext that is merely outdated is
replaced. --ask (or decrypt.ask in sopsman.yml) asks for every plaintext that
differs, also outside git.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			e, entries, err := g.setup(stdout, stdout, args)
			if err != nil {
				return err
			}
			opts := engine.DecryptOptions{Force: force, Ask: e.Config.Decrypt.Ask}
			if cmd.Flags().Changed("ask") {
				opts.Ask = ask
			}
			if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
				opts.Prompter = &linePrompter{in: bufio.NewReader(stdin), out: stdout}
			}
			return e.Decrypt(entries, opts)
		},
	}
	decrypt.Flags().BoolVarP(&force, "force", "f", false, "overwrite locally modified plaintexts without asking")
	decrypt.Flags().BoolVar(&ask, "ask", false, "ask before overwriting any plaintext that differs (default from decrypt.ask in sopsman.yml)")

	var forceEncrypt bool
	encrypt := &cobra.Command{
		Use:   "encrypt [paths...]",
		Short: "Encrypt plaintext files whose content or recipients changed",
		Long: `Encrypt every plaintext matched by a rule into its .enc counterpart.
A file is rewritten only when its content, recipients or options changed, and
unchanged values keep their ciphertext so git diffs stay minimal. Files you
have no key for are skipped with a warning. A plaintext older than a differing
encrypted file (for example after pulling a newer version) is refused unless
--force is given.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			e, entries, err := g.setup(stdout, stdout, args)
			if err != nil {
				return err
			}
			return e.Encrypt(entries, engine.EncryptOptions{Force: forceEncrypt})
		},
	}
	encrypt.Flags().BoolVarP(&forceEncrypt, "force", "f", false, "encrypt plaintexts even when the encrypted file is newer")

	root.AddCommand(
		encrypt,
		decrypt,
		&cobra.Command{
			Use:   "check [paths...]",
			Short: "Fail if any encrypted file is missing or stale, or a plaintext could leak into git",
			Long: `Write nothing, and exit 1 when an encrypted file is missing or stale, a
plaintext you can decrypt differs from its encrypted file, a plaintext is
tracked by git or not gitignored, or an untracked encrypted file is gitignored.
Without paths, also warn about rules that match no file or whose files all
match earlier rules; warnings do not change the exit code.`,
			RunE: func(cmd *cobra.Command, args []string) error {
				e, entries, err := g.setup(stdout, stdout, args)
				if err != nil {
					return err
				}
				return e.Check(entries, engine.CheckOptions{RuleWarnings: len(args) == 0})
			},
		},
		newStatusCmd(g, stdout),
		&cobra.Command{
			Use:   "clean [paths...]",
			Short: "Delete plaintexts whose content is safely held by their encrypted files",
			Long: `Delete each plaintext only when its encrypted file decrypts with your keys
and the plaintext is identical to the decrypted content, or differs only in
formatting that sopsman itself wrote. Every other plaintext is kept with the
reason. Exits 1 when any plaintext is kept.`,
			RunE: func(cmd *cobra.Command, args []string) error {
				e, entries, err := g.setup(stdout, stdout, args)
				if err != nil {
					return err
				}
				return e.Clean(entries)
			},
		},
		&cobra.Command{
			Use:   "match PATH...",
			Short: "Show which rule manages each path, with its encrypted name and recipients",
			Long: `Show which rule manages each path, the glob that matched, the encrypted
file name and the recipients, and any later rule that also matches but is not
used. Paths may be plaintext or encrypted names and need not exist; no file or
key is read. Exits 1 when any path is not managed.`,
			Args: cobra.MinimumNArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				cfg, err := g.load()
				if err != nil {
					return err
				}
				cwd, err := os.Getwd()
				if err != nil {
					return err
				}
				return engine.New(cfg, stdout).Match(cwd, args)
			},
		},
		newRecipientCmd(g, stdout),
	)
	return root
}

func (g *globals) load() (*config.Config, error) {
	path := g.configPath
	if path == "" {
		cwd, err := os.Getwd()
		if err != nil {
			return nil, err
		}
		if path, err = config.Find(cwd); err != nil {
			return nil, err
		}
	}
	return config.Load(path)
}

// setup loads the config and discovers the entries narrowed to args. A note
// that no managed file was found goes to notice.
func (g *globals) setup(out, notice io.Writer, args []string) (*engine.Engine, []files.Entry, error) {
	cfg, err := g.load()
	if err != nil {
		return nil, nil, err
	}
	e := engine.New(cfg, out)
	e.Jobs = g.jobs
	e.Verbose = g.verbose
	e.Color = useColor(out)
	cwd, err := os.Getwd()
	if err != nil {
		return nil, nil, err
	}
	entries, err := e.Entries(cwd, args)
	if err != nil {
		return nil, nil, err
	}
	if len(entries) == 0 {
		fmt.Fprintln(notice, "no managed files found")
	}
	return e, entries, nil
}

// useColor reports whether out is a terminal and NO_COLOR is unset.
func useColor(out io.Writer) bool {
	f, ok := out.(*os.File)
	return ok && os.Getenv("NO_COLOR") == "" && term.IsTerminal(int(f.Fd()))
}

func newStatusCmd(g *globals, stdout io.Writer) *cobra.Command {
	var opts engine.StatusOptions
	cmd := &cobra.Command{
		Use:   "status [paths...]",
		Short: "List managed files with their rule, recipients and state",
		Long: `List managed files with their rule, recipients, plaintext and encrypted
state, and whether you can decrypt them. Filter flags combine: a file is listed
only when it passes all of them. --problems does not run the git checks of
check (tracked or not gitignored plaintexts).`,
		RunE: func(cmd *cobra.Command, args []string) error {
			notice := stdout
			if opts.JSON {
				notice = cmd.ErrOrStderr()
			}
			e, entries, err := g.setup(stdout, notice, args)
			if err != nil {
				return err
			}
			return e.Status(entries, opts)
		},
	}
	f := cmd.Flags()
	f.BoolVar(&opts.Decryptable, "decryptable", false, "list only files you can decrypt")
	f.StringVar(&opts.Recipient, "recipient", "", "list only files the recipient NAME can decrypt, per the encrypted file's key stanzas")
	f.BoolVar(&opts.Problems, "problems", false, "list only files with an error, a missing or stale encrypted file, or a differing plaintext (git checks are in check only)")
	f.BoolVar(&opts.JSON, "json", false, `print {"version": 1, "files": [...]} instead of the table`)
	return cmd
}

func newRecipientCmd(g *globals, stdout io.Writer) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "recipient",
		Short: "Add, replace the keys of, or remove recipients in sopsman.yml",
	}
	var groups []string
	add := &cobra.Command{
		Use:   "add NAME",
		Short: "Add a recipient, optionally to groups; run encrypt afterwards to re-key files",
		Args:  cobra.ExactArgs(1),
	}
	addKeys := keyFlags(add)
	add.RunE = func(c *cobra.Command, args []string) error {
		path, spec, err := g.keySpec(addKeys)
		if err != nil {
			return err
		}
		if err := config.AddRecipient(path, args[0], spec, groups); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "added recipient %s; run `sopsman encrypt` to re-key affected files\n", args[0])
		return nil
	}
	add.Flags().StringSliceVarP(&groups, "group", "g", nil, "group to add the recipient to (repeatable)")

	set := &cobra.Command{
		Use:   "set NAME",
		Short: "Replace a recipient's keys, keeping its groups and rules; run encrypt afterwards to rotate files",
		Long: `Replace a recipient's keys, for example after a lost laptop or a new age key.
The recipient keeps every group and rule reference. Run encrypt afterwards to
rotate the data key of every file the recipient can read, as someone who can
still decrypt those files: the recipient's new key cannot.`,
		Args: cobra.ExactArgs(1),
	}
	setKeys := keyFlags(set)
	set.RunE = func(c *cobra.Command, args []string) error {
		path, spec, err := g.keySpec(setKeys)
		if err != nil {
			return err
		}
		if err := config.SetRecipient(path, args[0], spec); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "replaced the keys of recipient %s; run `sopsman encrypt` as someone who can still decrypt its files to rotate them\n", args[0])
		return nil
	}

	remove := &cobra.Command{
		Use:   "remove NAME",
		Short: "Remove a recipient and its group and rule references; run encrypt afterwards to rotate keys",
		Args:  cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			path, err := g.path()
			if err != nil {
				return err
			}
			if err := config.RemoveRecipient(path, args[0]); err != nil {
				return err
			}
			fmt.Fprintf(stdout, "removed recipient %s; run `sopsman encrypt` to rotate data keys of affected files\n", args[0])
			return nil
		},
	}
	cmd.AddCommand(add, set, remove)
	return cmd
}

// keyFlags registers one repeatable flag per key type on cmd and returns a
// function reading their values.
func keyFlags(cmd *cobra.Command) func() map[string][]string {
	vals := map[string]*[]string{}
	for _, typ := range config.KeyTypes {
		v := []string{}
		vals[typ] = &v
		cmd.Flags().StringSliceVar(&v, strings.ReplaceAll(typ, "_", "-"), nil, typ+" key (repeatable)")
	}
	return func() map[string][]string {
		spec := map[string][]string{}
		for typ, v := range vals {
			spec[typ] = *v
		}
		return spec
	}
}

// keySpec returns the config path and the validated keys given by flags.
func (g *globals) keySpec(flags func() map[string][]string) (string, map[string][]string, error) {
	path, err := g.path()
	if err != nil {
		return "", nil, err
	}
	spec := flags()
	if _, err := secret.BuildKeys(spec); err != nil {
		return "", nil, fmt.Errorf("invalid key: %w", err)
	}
	return path, spec, nil
}

func (g *globals) path() (string, error) {
	if g.configPath != "" {
		return g.configPath, nil
	}
	cwd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	return config.Find(cwd)
}

type linePrompter struct {
	in  *bufio.Reader
	out io.Writer
}

func (p *linePrompter) Confirm(q string) (engine.Choice, error) {
	for {
		fmt.Fprint(p.out, q)
		line, err := p.in.ReadString('\n')
		if err != nil && line == "" {
			return engine.ChoiceNo, err
		}
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "y", "yes":
			return engine.ChoiceYes, nil
		case "n", "no", "":
			return engine.ChoiceNo, nil
		case "d", "diff":
			return engine.ChoiceDiff, nil
		}
	}
}
