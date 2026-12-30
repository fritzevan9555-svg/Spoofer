// Package cli implements the Msfirmware command-line interface.
package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"text/tabwriter"
	"time"

	"github.com/fritzevan9555-svg/msfirmware/internal/detect"
	"github.com/fritzevan9555-svg/msfirmware/internal/model"
	"github.com/fritzevan9555-svg/msfirmware/internal/report"
	"github.com/fritzevan9555-svg/msfirmware/internal/spoof"
)

// Version is set at build time via -ldflags.
var Version = "dev"

// currentArgs holds the full argument list for the running invocation.
var currentArgs []string

// restArgs returns the arguments after the command name, for flag parsing.
func restArgs() []string {
	if len(currentArgs) <= 2 {
		return nil
	}
	return currentArgs[2:]
}

const usageText = `Msfirmware — universal hardware msfirmware

Usage:
  msfirmware            Spoof this machine once, permanently (no arguments)
  msfirmware <command>  Run a specific command

Commands:
  auto       One-shot: scan, generate a random identity, apply it
  scan       Inventory the real hardware of this machine
  spoof      Generate or load a profile and apply it to the system
  status     Show the currently applied spoof profile
  verify     Read spoofed values back and confirm they match the profile
  info       Show the active hardware report (real or spoofed)
  sensors    Show sensor readings (with jitter when spoofed)
  serve      Run the local HTTP API + dashboard
  env        Print environment exports for the applied spoof (non-Windows)
  restore    Revert all spoofing (only needed to change identity later)
  version    Print version information

Running msfirmware with no arguments (or double-clicking it) spoofs the machine
once and is permanent: re-running just reports the applied profile. Run
"msfirmware <command> -h" for command-specific flags.
`

// Run executes the CLI and returns a process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	currentArgs = args
	delegated = false // this invocation has not handed off to an elevated child
	if len(args) < 2 {
		if isInteractive() {
			return runOneShot(os.Stdin, stdout, stderr)
		}
		fmt.Fprint(stdout, usageText)
		return 0
	}
	return runCommand(args[1], stdout, stderr)
}

// runCommand dispatches one command. cmd is the subcommand name; extra
// arguments come from the global currentArgs.
func runCommand(cmd string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)

	switch cmd {
	case "auto":
		return cmdAuto(fs, stdout, stderr)
	case "scan":
		return cmdScan(fs, stdout, stderr)
	case "spoof":
		return cmdSpoof(fs, stdout, stderr)
	case "restore":
		return cmdRestore(fs, stdout, stderr)
	case "status":
		return cmdStatus(fs, stdout, stderr)
	case "verify":
		return cmdVerify(fs, stdout, stderr)
	case "info":
		return cmdInfo(fs, stdout, stderr)
	case "sensors":
		return cmdSensors(fs, stdout, stderr)
	case "serve":
		return cmdServe(fs, stdout, stderr)
	case "env":
		return cmdEnv(fs, stdout, stderr)
	case "version":
		fmt.Fprintf(stdout, "msfirmware %s\n", Version)
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usageText)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", cmd)
		fmt.Fprint(stderr, usageText)
		return 2
	}
}

// delegated records that this invocation handed the real work to an elevated
// child process (see ensureAdminOrElevate). Callers use it to skip
// double-reporting: the child prints the outcome in its own window.
var delegated bool

// ensureAdminOrElevate makes the process privileged, one click at a time.
// On Windows a non-elevated invocation relaunches itself through the UAC
// prompt and returns false — the elevated child redoes the same command and
// prints everything, so the caller must stop quietly (exit 0) instead of
// falling through to the unprivileged path. On non-Windows platforms (and
// once already elevated) it returns true and the caller proceeds.
func ensureAdminOrElevate(stdout, stderr io.Writer) bool {
	if isAdmin() {
		return true
	}
	if relaunchElevated(currentArgs[1:], stdout) {
		delegated = true
		return false
	}
	requireAdmin(stderr)
	return false
}

// requireAdmin prints guidance and returns false when the process cannot
// perform privileged work (HKLM writes, boot-sector patches).
func requireAdmin(stderr io.Writer) bool {
	if isAdmin() {
		return true
	}
	fmt.Fprintln(stderr, "This command needs administrator privileges.")
	fmt.Fprintln(stderr, "")
	fmt.Fprintln(stderr, "  Right-click msfirmware.exe and choose \"Run as administrator\",")
	fmt.Fprintln(stderr, "  or open a terminal as Administrator and run it from there.")
	fmt.Fprintln(stderr, "")
	fmt.Fprintln(stderr, "scan, info, status, verify and spoof previews work without admin.")
	return false
}

func cmdAuto(fs *flag.FlagSet, stdout, stderr io.Writer) int {
	style := fs.String("style", "", "random style: gaming, workstation, budget, server, laptop, home-lab")
	seed := fs.Int64("seed", 0, "random seed (0 = random)")
	name := fs.String("name", "", "override profile name")
	noSmbios := fs.Bool("no-smbios", false, "skip the kernel-driver patches (registry-only mode)")
	reboot := fs.Bool("reboot", false, "reboot 5s after apply so kernel drivers pick up the new identity")
	fs.Parse(restArgs())

	if !ensureAdminOrElevate(stdout, stderr) {
		if delegated {
			return 0 // the elevated child prints the real outcome
		}
		return 3
	}

	// Re-apply must start from the real machine, not the still-spoofed state:
	// restore any previous spoof BEFORE scanning hardware so the storage/GPU/
	// CPU old identities and backups describe the real hardware again.
	engine, err := spoof.NewEngine()
	if err != nil {
		fmt.Fprintf(stderr, "engine: %v\n", err)
		return 1
	}
	engine.SkipSmbiosDriver = *noSmbios
	if prev, rerr := engine.Restore(); rerr != nil {
		fmt.Fprintf(stderr, "restore previous: %v\n", rerr)
	} else if prev != nil && len(prev.Warnings) > 0 {
		printWarnings(stdout, prev.Warnings, "restored previous profile with warnings")
	}

	fmt.Fprintln(stdout, "Scanning hardware...")
	real, err := detect.Report()
	if err != nil {
		fmt.Fprintf(stderr, "detect: %v\n", err)
		return 1
	}

	p, err := spoof.RandomProfile(spoof.RandomOptions{Seed: *seed, Style: *style})
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	// CPUID cannot be virtualized from our driver, so keep the CPUID-visible
	// CPU identity (model/vendor/cores/features) equal to the real processor
	// and randomize only what CPUID does not expose (serial/lot/microcode).
	// That keeps CPUID, SMBIOS Type 4, the boot-time CPU registry values and
	// WMI in agreement on an auto-spoofed machine.
	if real.CPU.Model != "" && p.CPU != nil {
		cpu := real.CPU
		cpu.Serial = p.CPU.Serial
		cpu.Lot = p.CPU.Lot
		cpu.MicrocodeUpdate = p.CPU.MicrocodeUpdate
		p.CPU = &cpu
	}
	if *name != "" {
		p.Name = *name
	}

	fmt.Fprintf(stdout, "Applying profile %q...\n", p.Name)
	result, err := engine.Apply(real, p)
	if err != nil {
		fmt.Fprintf(stderr, "apply: %v\n", err)
		return 1
	}

	// Compact identity summary instead of the full profile JSON: the point of
	// "auto" is that the user never has to read a wall of output.
	merged := spoof.Apply(real, p)
	fmt.Fprintln(stdout, "\nNew identity:")
	printIdentity(stdout, merged)
	fmt.Fprintf(stdout, "\nDone — %d changes applied.\n", len(result.Changes))
	printWarnings(stdout, result.Warnings, "applied what was possible")
	fmt.Fprintf(stdout, "\nState saved to %s\n", engine.StateDir)
	fmt.Fprintln(stdout, "This spoof is permanent — it survives reboots, including")
	fmt.Fprintln(stdout, "the kernel-level SMBIOS patches applied at boot.")
	fmt.Fprintln(stdout, "Reboot now so kernel drivers pick up the new identity.")
	fmt.Fprintln(stdout, "Check: msfirmware verify")
	if *reboot {
		if err := spoof.RebootNow(); err != nil {
			fmt.Fprintf(stderr, "reboot: %v\n", err)
		}
	}
	return 0
}

// printIdentity prints the key spoofed identity fields, skipping empties.
func printIdentity(w io.Writer, r *model.Report) {
	line := func(label, val string) {
		if val != "" {
			fmt.Fprintf(w, "  %-14s %s\n", label+":", val)
		}
	}
	line("Computer name", r.Identifiers.ComputerName)
	line("CPU", r.CPU.Model)
	line("GPU", r.GPU.Name)
	if r.RAM.TotalGB > 0 {
		ram := fmt.Sprintf("%.0f GB", r.RAM.TotalGB)
		if r.RAM.Type != "" {
			ram += " " + r.RAM.Type
		}
		if r.RAM.SpeedMHz > 0 {
			ram += fmt.Sprintf(" %dMHz", r.RAM.SpeedMHz)
		}
		line("RAM", ram)
	}
	line("Machine GUID", r.Identifiers.MachineGUID)
}

func cmdScan(fs *flag.FlagSet, stdout, stderr io.Writer) int {
	jsonOut := fs.Bool("json", false, "output JSON instead of text")
	fs.Parse(restArgs())
	r, err := detect.Report()
	if err != nil {
		fmt.Fprintf(stderr, "scan failed: %v\n", err)
		return 1
	}
	if *jsonOut {
		if err := report.JSON(stdout, r); err != nil {
			fmt.Fprintf(stderr, "json: %v\n", err)
			return 1
		}
		return 0
	}
	report.Text(stdout, r)
	return 0
}

func cmdSpoof(fs *flag.FlagSet, stdout, stderr io.Writer) int {
	random := fs.Bool("random", false, "generate a random profile")
	style := fs.String("style", "", "random style: gaming, workstation, budget, server, laptop, home-lab")
	seed := fs.Int64("seed", 0, "random seed (0 = random)")
	file := fs.String("file", "", "path to a profile JSON file")
	apply := fs.Bool("apply", false, "apply to the system (registry/env); default is preview only")
	save := fs.String("save", "", "save the resulting profile to this path")
	name := fs.String("name", "", "override profile name")
	dryRun := fs.Bool("dry-run", false, "show changes without applying (implies no --apply)")
	noSmbios := fs.Bool("no-smbios", false, "skip the kernel-driver patches (registry-only mode)")
	reboot := fs.Bool("reboot", false, "reboot 5s after apply so kernel drivers pick up the new identity")
	fs.Parse(restArgs())

	// Privileged work happens only when actually applying (and never for a
	// dry run). Delegate to an elevated child before generating anything, so
	// the parent never prints a profile the child will throw away and redo.
	if *apply && !*dryRun {
		if !ensureAdminOrElevate(stdout, stderr) {
			if delegated {
				return 0 // the elevated child prints the real outcome
			}
			return 3
		}
	}

	var p *spoof.Profile
	var err error
	switch {
	case *file != "":
		p, err = spoof.LoadProfile(*file)
		if err != nil {
			fmt.Fprintf(stderr, "%v\n", err)
			return 1
		}
	case *random:
		p, err = spoof.RandomProfile(spoof.RandomOptions{
			Seed:  *seed,
			Style: *style,
		})
		if err != nil {
			fmt.Fprintf(stderr, "%v\n", err)
			return 1
		}
	default:
		fmt.Fprint(stderr, "specify --random or --file <profile.json>\n")
		return 2
	}
	if *name != "" {
		p.Name = *name
	}
	if *save != "" {
		if err := spoof.SaveProfile(*save, p); err != nil {
			fmt.Fprintf(stderr, "save profile: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "Saved profile to %s\n", *save)
	}

	// Show the profile as JSON.
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(p); err != nil {
		fmt.Fprintf(stderr, "encode profile: %v\n", err)
		return 1
	}

	if *dryRun {
		real, err := detect.Report()
		if err != nil {
			fmt.Fprintf(stderr, "detect: %v\n", err)
			return 1
		}
		engine, err := spoof.NewEngine()
		if err != nil {
			fmt.Fprintf(stderr, "engine: %v\n", err)
			return 1
		}
		engine.SkipSmbiosDriver = *noSmbios
		result, err := engine.DryRun(real, p)
		if err != nil {
			fmt.Fprintf(stderr, "dry-run: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "\nDry run — %d change(s) this apply would make (nothing written):\n", len(result.Changes))
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		for _, c := range result.Changes {
			old := c.Old
			if old == "" {
				old = "(new value)"
			}
			fmt.Fprintf(tw, "  %s\t%s\t%s → %s\n", c.Target, c.Key, summarize(old), summarize(c.New))
		}
		tw.Flush()
		printWarnings(stdout, result.Warnings, "skipped while planning")
		return 0
	}
	if !*apply {
		fmt.Fprintln(stdout, "\nPreview only. Add --apply to write changes to the system.")
		return 0
	}

	engine, err := spoof.NewEngine()
	if err != nil {
		fmt.Fprintf(stderr, "engine: %v\n", err)
		return 1
	}
	engine.SkipSmbiosDriver = *noSmbios
	if prev, rerr := engine.Restore(); rerr != nil {
		fmt.Fprintf(stderr, "restore previous: %v\n", rerr)
	} else if prev != nil && len(prev.Warnings) > 0 {
		printWarnings(stdout, prev.Warnings, "restored previous profile with warnings")
	}
	real, err := detect.Report()
	if err != nil {
		fmt.Fprintf(stderr, "detect: %v\n", err)
		return 1
	}
	result, err := engine.Apply(real, p)
	if err != nil {
		fmt.Fprintf(stderr, "apply: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "\nApplied profile %q (%d changes):\n", p.Name, len(result.Changes))
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	for _, c := range result.Changes {
		fmt.Fprintf(tw, "  %s\t%s\t%s\n", c.Target, c.Key, summarize(c.New))
	}
	tw.Flush()
	printWarnings(stdout, result.Warnings, "applied what was possible")
	fmt.Fprintf(stdout, "\nState saved to %s\n", engine.StateDir)
	fmt.Fprintln(stdout, "NOTE: some values (WMI/SMBIOS-level) update immediately;")
	fmt.Fprintln(stdout, "      registry and environment changes apply to NEW processes.")
	if *reboot {
		if err := spoof.RebootNow(); err != nil {
			fmt.Fprintf(stderr, "reboot: %v\n", err)
		}
	}
	return 0
}

// printWarnings lists non-fatal problems (a locked key, an unreadable boot
// sector, ...) so a partial run is visible instead of silently ignored. verb
// describes what the run did ("applied what was possible", ...) so the header
// is accurate for apply, restore, dry-run and verify alike.
func printWarnings(w io.Writer, warnings []string, verb string) {
	if len(warnings) == 0 {
		return
	}
	fmt.Fprintf(w, "\n%d warning(s) — %s:\n", len(warnings), verb)
	for _, msg := range warnings {
		fmt.Fprintf(w, "  ! %s\n", msg)
	}
}

func summarize(s string) string {
	if len(s) > 60 {
		return s[:57] + "..."
	}
	if s == "" {
		return "(removed)"
	}
	return s
}

func cmdRestore(fs *flag.FlagSet, stdout, stderr io.Writer) int {
	fs.Parse(restArgs())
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
	if st == nil {
		fmt.Fprintln(stdout, "Nothing to restore — no spoof is currently applied.")
		return 0
	}
	if !ensureAdminOrElevate(stdout, stderr) {
		if delegated {
			return 0 // the elevated child prints the real outcome
		}
		return 3
	}
	result, err := engine.Restore()
	if err != nil {
		fmt.Fprintf(stderr, "restore: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Restored %d changes:\n", len(result.Changes))
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	for _, c := range result.Changes {
		fmt.Fprintf(tw, "  %s\t%s\t%s\n", c.Target, c.Key, summarize(c.New))
	}
	tw.Flush()
	printWarnings(stdout, result.Warnings, "restored what was possible")
	fmt.Fprintln(stdout, "\nSystem restored to original hardware values.")
	return 0
}

func cmdStatus(fs *flag.FlagSet, stdout, stderr io.Writer) int {
	fs.Parse(restArgs())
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
	if st == nil {
		fmt.Fprintln(stdout, "No spoof profile is currently applied.")
		fmt.Fprintln(stdout, "Use: msfirmware spoof --random --apply")
		return 0
	}
	fmt.Fprintf(stdout, "Applied profile: %s\n", st.ProfileName)
	fmt.Fprintf(stdout, "Applied at:      %s\n", st.AppliedAt.Format(time.RFC3339))
	fmt.Fprintf(stdout, "Registry/env backups: %d\n", len(st.Backups))
	fmt.Fprintf(stdout, "Env vars:             %d\n", len(st.EnvVars))
	if line := spoof.DriverStatusLine(); line != "" {
		fmt.Fprintf(stdout, "Driver (live):        %s\n", line)
	}
	if st.Profile != nil && st.Profile.Description != "" {
		fmt.Fprintf(stdout, "Description:         %s\n", st.Profile.Description)
	}
	return 0
}

func cmdVerify(fs *flag.FlagSet, stdout, stderr io.Writer) int {
	fs.Parse(restArgs())
	engine, err := spoof.NewEngine()
	if err != nil {
		fmt.Fprintf(stderr, "engine: %v\n", err)
		return 1
	}
	res, err := engine.Verify()
	if err != nil {
		fmt.Fprintf(stderr, "verify: %v\n", err)
		return 1
	}
	if !res.Applied {
		fmt.Fprintln(stdout, "No spoof is currently applied — nothing to verify.")
		fmt.Fprintln(stdout, "Use: msfirmware spoof --random --apply")
		return 0
	}
	fmt.Fprintf(stdout, "Verifying applied spoof %q\n\n", res.ProfileName)
	okCount, skipCount := 0, 0
	for _, it := range res.Items {
		fmt.Fprintln(stdout, it.String())
		switch it.Status {
		case "ok":
			okCount++
		case "skipped":
			skipCount++
		}
	}
	printWarnings(stdout, res.Warnings, "checked what was possible")
	if len(res.Items) == 0 {
		fmt.Fprintln(stdout, "\nNo checks ran on this platform.")
		return 0
	}
	if res.VerifyOK() {
		fmt.Fprintf(stdout, "\n%d/%d checks passed", okCount, len(res.Items))
		if skipCount > 0 {
			fmt.Fprintf(stdout, " (%d skipped)", skipCount)
		}
		fmt.Fprintln(stdout, ".")
		fmt.Fprintln(stdout, "TIP: run this again after a reboot to confirm the spoof persisted.")
		return 0
	}
	fmt.Fprintln(stdout, "\nSome values do not match the profile. Re-apply with:")
	fmt.Fprintln(stdout, "  msfirmware spoof --random --apply")
	return 1
}

func cmdInfo(fs *flag.FlagSet, stdout, stderr io.Writer) int {
	jsonOut := fs.Bool("json", false, "output JSON")
	real := fs.Bool("real", false, "show the real (unspoofed) report")
	fs.Parse(restArgs())
	r, err := detect.Report()
	if err != nil {
		fmt.Fprintf(stderr, "detect: %v\n", err)
		return 1
	}
	if !*real {
		engine, err := spoof.NewEngine()
		if err == nil {
			r = engine.CurrentReport(r)
		}
	}
	if *jsonOut {
		if err := report.JSON(stdout, r); err != nil {
			fmt.Fprintf(stderr, "json: %v\n", err)
			return 1
		}
		return 0
	}
	report.Text(stdout, r)
	return 0
}

func cmdSensors(fs *flag.FlagSet, stdout, stderr io.Writer) int {
	live := fs.Bool("live", false, "continuously print jittered readings (Ctrl-C to stop)")
	interval := fs.Duration("interval", 2*time.Second, "refresh interval for --live")
	jsonOut := fs.Bool("json", false, "output JSON")
	fs.Parse(restArgs())

	r, err := detect.Report()
	if err != nil {
		fmt.Fprintf(stderr, "detect: %v\n", err)
		return 1
	}
	engine, err := spoof.NewEngine()
	if err == nil {
		if st, _ := engine.LoadState(); st != nil && st.Report != nil {
			r = st.Report
		}
	}
	sim := spoof.NewSensorSimulator(&r.Sensors)

	print := func() {
		s := sim.Live()
		if *jsonOut {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(s)
			return
		}
		printSensors(stdout, s)
	}
	print()
	if *live {
		ticker := time.NewTicker(*interval)
		defer ticker.Stop()
		for range ticker.C {
			print()
		}
	}
	return 0
}

func printSensors(w io.Writer, s *model.Sensors) {
	groups := []struct {
		title string
		items []model.Reading
	}{
		{"TEMPERATURES", s.Temperatures},
		{"VOLTAGES", s.Voltages},
		{"POWER", s.PowerDraws},
		{"CLOCKS", s.ClockSpeeds},
		{"FANS", s.FanSpeeds},
	}
	for _, g := range groups {
		if len(g.items) == 0 {
			continue
		}
		fmt.Fprintf(w, "\n%s\n", g.title)
		for _, rd := range g.items {
			fmt.Fprintf(w, "  %-28s %8.2f %s\n", rd.Name, rd.Value, rd.Unit)
		}
	}
}

func cmdEnv(fs *flag.FlagSet, stdout, stderr io.Writer) int {
	fs.Parse(restArgs())
	engine, err := spoof.NewEngine()
	if err != nil {
		fmt.Fprintf(stderr, "engine: %v\n", err)
		return 1
	}
	path := filepath.Join(engine.StateDir, "env.sh")
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(stdout, "No spoofed environment file found. Apply a spoof first:")
		fmt.Fprintln(stdout, "  msfirmware spoof --random --apply")
		return 0
	}
	stdout.Write(data)
	return 0
}
