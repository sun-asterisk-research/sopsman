package engine

import (
	"bytes"
	"strings"
	"testing"
)

func TestDiffStat(t *testing.T) {
	for _, c := range []struct {
		a, b     string
		ins, del int
	}{
		{"", "a\nb\n", 2, 0},
		{"a\nb\n", "", 0, 2},
		{"a\nb\nc\n", "a\nB\nc\n", 1, 1},
		{"a\nb\n", "a\nb\nc\n", 1, 0},
		{"a\n", "a", 1, 1},
		{"a\nb\n", "a\nb\n", 0, 0},
	} {
		var a []byte
		if c.a != "" {
			a = []byte(c.a)
		}
		if ins, del := diffStat(a, []byte(c.b)); ins != c.ins || del != c.del {
			t.Errorf("diffStat(%q, %q) = +%d -%d, want +%d -%d", c.a, c.b, ins, del, c.ins, c.del)
		}
	}
}

func TestDiffStatCountsRepeatedLines(t *testing.T) {
	// Lines that repeat often in long files must still be counted, which
	// difflib's autojunk heuristic would otherwise skip.
	a := strings.Repeat("x: 1\n", 300)
	b := a + strings.Repeat("x: 1\n", 5)
	if ins, del := diffStat([]byte(a), []byte(b)); ins != 5 || del != 0 {
		t.Fatalf("got +%d -%d, want +5 -0", ins, del)
	}
}

func TestChangeReportPrint(t *testing.T) {
	var out bytes.Buffer
	r := &changeReport{e: &Engine{Out: &out}}
	r.changed("a/long/secret.yaml", []byte("k: 1\n"), []byte("k: 2\n"), "")
	r.changed("b.env", nil, []byte(strings.Repeat("v\n", 80)), "new")
	r.changed("c.yaml", []byte("k\n"), []byte("k\n"), "rekeyed +bob")
	r.notice("warning", "d.yaml", "plaintext present but no key; not encrypted")
	r.same("e.yaml")
	r.withoutKey("f.yaml", "no key")
	r.print()

	want := " a/long/secret.yaml |  2 +-\n" +
		" b.env              | 80 " + strings.Repeat("+", barWidth) + " (new)\n" +
		" c.yaml             |  0 (rekeyed +bob)\n" +
		"  warning    d.yaml (plaintext present but no key; not encrypted)\n" +
		"3 files changed, 81 insertions(+), 1 deletion(-); 1 up to date, 1 skipped (no key)\n"
	if out.String() != want {
		t.Fatalf("got:\n%s\nwant:\n%s", out.String(), want)
	}
}

func TestChangeReportVerboseAndColor(t *testing.T) {
	var out bytes.Buffer
	r := &changeReport{e: &Engine{Out: &out, Verbose: true, Color: true}}
	r.changed("a.yaml", []byte("k: 1\n"), []byte("k: 2\n"), "")
	r.same("e.yaml")
	r.withoutKey("f.yaml", "no key: details")
	r.print()

	want := " a.yaml | 2 " + ansiGreen + "+" + ansiReset + ansiRed + "-" + ansiReset + "\n" +
		"  up-to-date e.yaml\n" +
		"  skipped    f.yaml (no key: details)\n" +
		"1 file changed, 1 insertion(+), 1 deletion(-); 1 up to date, 1 skipped (no key)\n"
	if out.String() != want {
		t.Fatalf("got:\n%q\nwant:\n%q", out.String(), want)
	}
}

func TestSummaryLine(t *testing.T) {
	for _, c := range []struct {
		files, ins, del, upToDate, noKey int
		want                             string
	}{
		{0, 0, 0, 0, 0, "Nothing to do"},
		{0, 0, 0, 0, 2, "Nothing to do; 2 skipped (no key)"},
		{0, 0, 0, 1, 0, "Up to date (1 file)"},
		{0, 0, 0, 3, 2, "Up to date (3 files); 2 skipped (no key)"},
		{1, 0, 0, 0, 0, "1 file changed, 0 insertions(+), 0 deletions(-)"},
		{2, 0, 4, 0, 0, "2 files changed, 4 deletions(-)"},
	} {
		if got := summaryLine(c.files, c.ins, c.del, c.upToDate, c.noKey); got != c.want {
			t.Errorf("summaryLine(%v) = %q, want %q", c, got, c.want)
		}
	}
}

func TestColorDiff(t *testing.T) {
	d := "--- local a\n+++ encrypted a\n@@ -1 +1 @@\n-old\n+new\n ctx\n"
	want := ansiBold + "--- local a" + ansiReset + "\n" +
		ansiBold + "+++ encrypted a" + ansiReset + "\n" +
		ansiCyan + "@@ -1 +1 @@" + ansiReset + "\n" +
		ansiRed + "-old" + ansiReset + "\n" +
		ansiGreen + "+new" + ansiReset + "\n" +
		" ctx\n"
	if got := colorDiff(d); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
