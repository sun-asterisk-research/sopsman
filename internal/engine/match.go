package engine

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sun-asterisk-research/sopsman/internal/files"
)

// Match explains, for each path (resolved against cwd), which rule manages
// it, with the glob that matched, its encrypted path and recipients, and the
// later rules that also match it. Paths need not exist; no file or key is
// read. It returns ErrFailed when any path is not managed.
func (e *Engine) Match(cwd string, paths []string) error {
	cfgRel, err := filepath.Rel(e.Config.Root, e.Config.Path)
	if err != nil {
		return err
	}
	failed := false
	for _, arg := range paths {
		rel, err := files.Rel(e.Config.Root, cwd, arg)
		if err != nil {
			failed = true
			fmt.Fprintf(e.Out, "%s\n  error: %v\n", arg, err)
			continue
		}
		plain := rel
		if p, ok := files.PlainPath(rel); ok {
			plain = p
		}
		if rel == filepath.ToSlash(cfgRel) || plain == filepath.ToSlash(cfgRel) {
			failed = true
			fmt.Fprintf(e.Out, "%s\n  not managed (config file)\n", rel)
			continue
		}
		if slices.Contains(strings.Split(rel, "/"), ".git") {
			failed = true
			fmt.Fprintf(e.Out, "%s\n  not managed (inside .git)\n", rel)
			continue
		}
		enc := files.EncPath(plain)
		fmt.Fprintln(e.Out, plain)
		matches := files.MatchRules(e.Config.Rules, plain, enc)
		if len(matches) == 0 {
			failed = true
			fmt.Fprintln(e.Out, "  no rule matches")
			continue
		}
		first := matches[0]
		fmt.Fprintf(e.Out, "  rule %d  %s\n", first.Rule+1, first.Glob)
		fmt.Fprintf(e.Out, "  encrypted as %s\n", enc)
		if names, err := e.Config.Resolve(e.Config.Rules[first.Rule].Recipients); err != nil {
			fmt.Fprintf(e.Out, "  recipients: error: %v\n", err)
		} else {
			fmt.Fprintf(e.Out, "  recipients %s\n", strings.Join(names, ", "))
		}
		if len(matches) > 1 {
			var others []string
			for _, m := range matches[1:] {
				others = append(others, fmt.Sprint(m.Rule+1))
			}
			label := "rule"
			if len(others) > 1 {
				label = "rules"
			}
			fmt.Fprintf(e.Out, "  also matches %s %s (not used: rule %d comes first)\n", label, strings.Join(others, ", "), first.Rule+1)
		}
	}
	if failed {
		return ErrFailed
	}
	return nil
}
