package cli

import (
	"reflect"
	"strings"
	"testing"
)

// readNextArg mirrors os/exec's readNextArg (os/exec_windows.go): it splits
// the next argument off cmd and returns the remainder. Kept byte-for-byte
// faithful to the upstream algorithm so the round-trip test exercises the real
// parser semantics on every platform.
func readNextArg(cmd string) (arg string, rest string) {
	var b strings.Builder
	var inquote bool
	var nslash int
	flush := func(n int) { b.WriteString(strings.Repeat(`\`, n)) }
	for ; len(cmd) > 0; cmd = cmd[1:] {
		c := cmd[0]
		switch c {
		case ' ', '\t':
			if !inquote {
				flush(nslash)
				return b.String(), cmd[1:]
			}
		case '"':
			flush(nslash / 2)
			if nslash%2 == 0 {
				if inquote && len(cmd) > 1 && cmd[1] == '"' {
					b.WriteByte(c)
					cmd = cmd[1:]
				}
				inquote = !inquote
			} else {
				b.WriteByte(c)
			}
			nslash = 0
			continue
		case '\\':
			nslash++
			continue
		}
		flush(nslash)
		nslash = 0
		b.WriteByte(c)
	}
	flush(nslash)
	return b.String(), ""
}

// parseCommandLine is a faithful mirror of the MSVC-rule command-line parser
// the Go runtime applies to GetCommandLineW on Windows (the same algorithm as
// os/exec's commandLineToArgv). It lets the quoting round-trip be pinned on
// every platform, not just Windows.
func parseCommandLine(cmd string) []string {
	var args []string
	for len(cmd) > 0 {
		if cmd[0] == ' ' || cmd[0] == '\t' {
			cmd = cmd[1:]
			continue
		}
		var arg string
		arg, cmd = readNextArg(cmd)
		args = append(args, arg)
	}
	return args
}

// TestQuoteArgRoundTrip pins the Windows command-line contract: whatever
// relaunchElevated builds with quoteArg must parse back to the exact original
// arguments. The cases cover the shapes real flags produce, including the
// traps: embedded quotes, trailing backslashes (the classic escape-the-closing-
// quote bug), backslash runs before quotes, and the empty string.
func TestQuoteArgRoundTrip(t *testing.T) {
	cases := [][]string{
		{"spoof", "--random", "--apply"},
		{"spoof", "--name", "My Gaming Rig"},
		{"spoof", "--name", `say "hi" now`},
		{"spoof", "--file", `C:\Users\me\My Profiles\p.json`},
		{"spoof", "--save", `C:\my dir\`},
		{"spoof", "--save", `C:\dir\`},
		{"spoof", "--name", `trailing\`},
		{"spoof", "--name", `weird\\path`},
		{"spoof", "--name", ""},
		{"spoof", "--name", `a\\b"c\\d`},
		{"spoof", "--name", `back\"slash`},
		{"spoof", "--name", "  padded  "},
		{"spoof", "--name", "tab\tinside"},
		{"spoof", "--name", `only"quotes`},
	}
	for _, want := range cases {
		var line string
		for i, a := range want {
			if i > 0 {
				line += " "
			}
			line += quoteArg(a)
		}
		got := parseCommandLine(line)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("round-trip mismatch\n  want %#v\n  line %q\n  got  %#v", want, line, got)
		}
	}
}

// TestQuoteArgNoUnnecessaryQuoting keeps benign arguments unquoted so the
// child command line stays readable and short.
func TestQuoteArgNoUnnecessaryQuoting(t *testing.T) {
	for _, a := range []string{"spoof", "--random", "gaming", `C:\clean\path.json`} {
		if got := quoteArg(a); got != a {
			t.Errorf("quoteArg(%q) = %q, want unchanged", a, got)
		}
	}
}

// TestParseCommandLineMirror sanity-checks the parser mirror itself against
// known MSVC-rule inputs, so a bug in the mirror cannot mask a quoteArg bug.
func TestParseCommandLineMirror(t *testing.T) {
	cases := []struct {
		line string
		want []string
	}{
		{`foo bar`, []string{"foo", "bar"}},
		{`"foo bar"`, []string{"foo bar"}},
		{`"foo \"bar\" baz"`, []string{`foo "bar" baz`}},
		{`"foo bar\\"`, []string{`foo bar\`}}, // doubled trailing backslash -> literal backslash
		{`"foo bar\"`, []string{`foo bar"`}},  // \" is an escaped quote, not a backslash
		{`foo\ bar`, []string{`foo\`, "bar"}}, // backslash before a space is literal
		{`""`, []string{""}},
	}
	for _, c := range cases {
		if got := parseCommandLine(c.line); !reflect.DeepEqual(got, c.want) {
			t.Errorf("parseCommandLine(%q) = %#v, want %#v", c.line, got, c.want)
		}
	}
}
