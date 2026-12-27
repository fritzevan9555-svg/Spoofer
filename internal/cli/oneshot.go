package cli

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/fritzevan9555-svg/msfirmware/internal/spoof"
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
	currentArgs = []string{"msfirmware"} // bare runs carry no extra arguments
	code := runOneShotApply(stdout, stderr)
	// Pause on every non-delegated outcome — success, a declined UAC prompt
	// (exit 3), or an engine/detect/apply error (exit 1) — so the
	// double-clicked user always gets to read the result before the window
	// closes. When the work was handed to an elevated child, that child owns
	// its own window and pause, so the parent stays quiet.
	if !delegated {
		pauseForEnter(in, stdout)
	}
	return code
}

// runOneShotApply does the actual one-shot work: report an existing spoof, or
// apply a fresh one via cmdAuto.
func runOneShotApply(stdout, stderr io.Writer) int {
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
		return 0
	}
	fs := flag.NewFlagSet("auto", flag.ContinueOnError)
	fs.SetOutput(stderr)
	return cmdAuto(fs, stdout, stderr)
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
	fmt.Fprintln(w, "maintenance. Check it with: msfirmware verify")
	fmt.Fprintln(w, "A different identity? msfirmware restore, then run this again.")
}

// pauseForEnter keeps a double-clicked console window open after the work is
// done, so the result is readable instead of vanishing when the process
// exits. A drained or redirected stdin makes this a no-op.
func pauseForEnter(in io.Reader, w io.Writer) {
	fmt.Fprint(w, "\nPress Enter to close...")
	line, err := bufio.NewReader(in).ReadString('\n')
	// ReadString only returns without its delimiter on error, so any error
	// means no full line was consumed: close the prompt line off whether the
	// reader hit EOF empty or delivered a partial line first.
	if err != nil && !strings.HasSuffix(line, "\n") {
		fmt.Fprintln(w)
	}
}
