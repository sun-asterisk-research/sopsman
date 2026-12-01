package engine

import (
	"fmt"
	"strings"

	"github.com/pmezard/go-difflib/difflib"
)

// barWidth caps the +/- bar; larger changes are scaled down to fit.
const barWidth = 40

const (
	ansiGreen = "\x1b[32m"
	ansiRed   = "\x1b[31m"
	ansiCyan  = "\x1b[36m"
	ansiBold  = "\x1b[1m"
	ansiReset = "\x1b[0m"
)

type statRow struct {
	path, note string
	ins, del   int
}

type noticeRow struct{ status, path, detail string }

// changeReport collects the outcome of encrypt or decrypt and prints it like
// `git diff --stat`: written files with their plaintext line changes, then
// files that need attention, then a summary. Up-to-date files and files
// without a key are only counted unless the engine is verbose.
type changeReport struct {
	e        *Engine
	stats    []statRow
	notices  []noticeRow
	upToDate int
	noKey    int
}

// changed records a written file. before is nil when there was no previous
// plaintext.
func (r *changeReport) changed(path string, before, after []byte, note string) {
	ins, del := diffStat(before, after)
	r.stats = append(r.stats, statRow{path: path, note: note, ins: ins, del: del})
}

// notice records a file that needs attention; it is always printed.
func (r *changeReport) notice(status, path, detail string) {
	r.notices = append(r.notices, noticeRow{status, path, detail})
}

func (r *changeReport) same(path string) {
	r.upToDate++
	if r.e.Verbose {
		r.notice("up-to-date", path, "")
	}
}

func (r *changeReport) withoutKey(path, detail string) {
	r.noKey++
	if r.e.Verbose {
		r.notice("skipped", path, detail)
	}
}

func (r *changeReport) print() {
	pathW, numW, maxTotal := 0, 1, 0
	for _, s := range r.stats {
		pathW = max(pathW, len(s.path))
		numW = max(numW, len(fmt.Sprint(s.ins+s.del)))
		maxTotal = max(maxTotal, s.ins+s.del)
	}
	ins, del := 0, 0
	for _, s := range r.stats {
		ins += s.ins
		del += s.del
		line := fmt.Sprintf(" %-*s | %*d", pathW, s.path, numW, s.ins+s.del)
		if b := r.bar(s.ins, s.del, maxTotal); b != "" {
			line += " " + b
		}
		if s.note != "" {
			line += " (" + s.note + ")"
		}
		fmt.Fprintln(r.e.Out, line)
	}
	for _, n := range r.notices {
		r.e.line(n.status, n.path, n.detail)
	}
	fmt.Fprintln(r.e.Out, summaryLine(len(r.stats), ins, del, r.upToDate, r.noKey))
}

func (r *changeReport) bar(ins, del, maxTotal int) string {
	if maxTotal > barWidth {
		ins, del = scale(ins, maxTotal), scale(del, maxTotal)
	}
	plus, minus := strings.Repeat("+", ins), strings.Repeat("-", del)
	if r.e.Color {
		if plus != "" {
			plus = ansiGreen + plus + ansiReset
		}
		if minus != "" {
			minus = ansiRed + minus + ansiReset
		}
	}
	return plus + minus
}

// scale maps n in [0, maxTotal] onto the bar, keeping any nonzero count
// visible, as git does.
func scale(n, maxTotal int) int {
	if n == 0 {
		return 0
	}
	return 1 + n*(barWidth-1)/maxTotal
}

// summaryLine ends encrypt and decrypt output. When nothing was written it
// leads with the outcome instead of a zero count.
func summaryLine(files, ins, del, upToDate, noKey int) string {
	skipped := ""
	if noKey > 0 {
		skipped = fmt.Sprintf("%d skipped (no key)", noKey)
	}
	if files == 0 {
		s := "Nothing to do"
		if upToDate > 0 {
			s = fmt.Sprintf("Up to date (%d %s)", upToDate, plural(upToDate, "file", "files"))
		}
		if skipped != "" {
			s += "; " + skipped
		}
		return s
	}
	s := fmt.Sprintf("%d %s changed", files, plural(files, "file", "files"))
	// Like git: omit one side only when the other is nonzero.
	if ins > 0 || del == 0 {
		s += fmt.Sprintf(", %d %s(+)", ins, plural(ins, "insertion", "insertions"))
	}
	if del > 0 || ins == 0 {
		s += fmt.Sprintf(", %d %s(-)", del, plural(del, "deletion", "deletions"))
	}
	var rest []string
	if upToDate > 0 {
		rest = append(rest, fmt.Sprintf("%d up to date", upToDate))
	}
	if skipped != "" {
		rest = append(rest, skipped)
	}
	if len(rest) > 0 {
		s += "; " + strings.Join(rest, ", ")
	}
	return s
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// diffStat counts the lines inserted into and deleted from a to get b.
func diffStat(a, b []byte) (ins, del int) {
	m := difflib.NewMatcherWithJunk(splitLines(a), splitLines(b), false, nil)
	for _, op := range m.GetOpCodes() {
		switch op.Tag {
		case 'r':
			del += op.I2 - op.I1
			ins += op.J2 - op.J1
		case 'd':
			del += op.I2 - op.I1
		case 'i':
			ins += op.J2 - op.J1
		}
	}
	return ins, del
}

func splitLines(b []byte) []string {
	if len(b) == 0 {
		return nil
	}
	lines := strings.SplitAfter(string(b), "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}
