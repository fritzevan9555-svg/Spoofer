package cli

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/fritzevan9555-svg/spoofer/internal/spoof"
)

// runOneShot is the no-argument behavior: spoof this machine once,
// permanently. The product story is one click — double-clicking the exe (or
// running it bare in a terminal) either applies the spoof or, when one is
// already applied, reports it and stops. Re-running is a no-op by design:
// the spoof is permanent, so a second click must not re-randomize the
// identity underneath an already-working machine. Use "auto" or
// "spoof --random --apply" when a fresh identity is actually wanted.
//
// in is only used for the final keep-the-window-open pause; tests pass a
// drained reader so the pause returns immediately.
func runOneShot(in io.Reader, stdout, stderr io.Writer) int {
	currentArgs = []string{"spoofer"} // bare runs carry no extra arguments

	engine, err := spoof.NewEngine()
	if err != nil {
		fmt.Fprintf(stderr, "engine: %v\n", err)
		return 1
	}
	st, err := engine.LoadState()
	if err != nil {
		fmt.Fprintf(stderr, "load state: %v\n", err)
		return 1
	}
	if st != nil {
		printAlreadySpoofed(stdout, st)
		if !delegated {
			pauseForEnter(in, stdout)
		}
		return 0
	}
	fs := flag.NewFlagSet("auto", flag.ContinueOnError)
	fs.SetOutput(stderr)
	code := cmdAuto(fs, stdout, stderr)
	if code == 0 && !delegated {
		pauseForEnter(in, stdout)
	}
	return code
}

// printAlreadySpoofed reports the applied profile and why nothing more is
// needed. The wording is deliberately final: this tool spoofs once.
func printAlreadySpoofed(w io.Writer, st *spoof.State) {
	name := st.ProfileName
	if name == "" {
		name = "(unnamed profile)"
	}
	fmt.Fprintf(w, "This machine is already spoofed — nothing to do.\n\n")
	fmt.Fprintf(w, "  Profile:  %s\n", name)
	fmt.Fprintf(w, "  Applied:  %s\n", st.AppliedAt.Format("2006-01-02 15:04"))
	fmt.Fprintf(w, "  Backups:  %d original value(s) kept in state\n", len(st.Backups))
	fmt.Fprintln(w, "\nThe spoof is permanent: it survives reboots and needs no")
	fmt.Fprintln(w, "maintenance. Check it with: spoofer verify")
	fmt.Fprintln(w, "A different identity? spoofer restore, then run this again.")
}

// pauseForEnter keeps a double-clicked console window open after the work is
// done, so the result is readable instead of vanishing when the process
// exits. A drained or redirected stdin makes this a no-op.
func pauseForEnter(in io.Reader, w io.Writer) {
	fmt.Fprint(w, "\nPress Enter to close...")
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && strings.TrimSpace(line) == "" {
		fmt.Fprintln(w) // no input available: exit quietly
	}
}
