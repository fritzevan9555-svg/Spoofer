package cli

import "strings"

// quoteArg quotes a single argument for a Windows command line built for
// ShellExecuteW (and any MSVC-rule parser: the Go runtime, cmd.exe, and
// CreateProcess all use the same rules).
//
// The rules it has to satisfy, as the inverse of the parser documented at
// http://daviddeley.com/autohotkey/parameters/parameters.htm#WINARGV:
//
//   - 2N backslashes followed by a quote  -> N backslashes, toggle quoting
//   - 2N+1 backslashes followed by a quote -> N backslashes, literal quote
//   - backslashes anywhere else are literal
//
// So an argument is quoted only when it must be (empty, or containing a
// space, tab, or quote), embedded quotes get an escaping backslash, and a
// trailing run of backslashes is doubled so it cannot swallow the closing
// quote. parseCommandLine in the tests is a faithful mirror of the parser and
// pins the round-trip.
func quoteArg(a string) string {
	if a != "" && !strings.ContainsAny(a, " \t\"") {
		return a // safe unquoted
	}
	var b strings.Builder
	b.Grow(len(a) + 2)
	b.WriteByte('"')
	n := 0 // pending backslash run
	for i := 0; i < len(a); i++ {
		switch a[i] {
		case '\\':
			n++
		case '"':
			// Odd backslash count before the quote -> the quote is literal.
			b.WriteString(strings.Repeat(`\`, 2*n+1))
			b.WriteByte('"')
			n = 0
		default:
			b.WriteString(strings.Repeat(`\`, n))
			b.WriteByte(a[i])
			n = 0
		}
	}
	// Double the trailing run so it cannot escape the closing quote.
	b.WriteString(strings.Repeat(`\`, 2*n))
	b.WriteByte('"')
	return b.String()
}
