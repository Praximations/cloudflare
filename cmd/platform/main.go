// Command platform runs the platform: the control plane, edges and tunnel
// connectors, all from one binary.
//
//	platform dev            control plane and one edge in one process (local use)
//	platform control        the control plane: REST API, config distribution, certificates
//	platform edge           an edge: DNS, HTTP(S) proxy, tunnels
//	platform connector      a tunnel connector next to a private service
//	platform keygen         a config signing key pair
//	platform check-config   checks a config file as an edge would load it
//	platform token new      a new admin API token and its token file line
//	platform audit verify   checks the hash chain of an audit log
//	platform version        version information
//
// Run `platform help <command>` for a command's flags. Exit codes: 0
// success, 1 failure, 2 usage error. Logs go to stderr (text); secrets are
// only read from files (*-file flags), never from flags or the environment.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
)

// Set by the linker (-ldflags "-X main.version=... -X main.commit=...").
var (
	version = "dev"
	commit  = "dev"
)

// Exit codes.
const (
	exitOK    = 0
	exitFail  = 1
	exitUsage = 2
)

// env is what a command runs with: its output streams and its logger
// (set once the flags are parsed).
type env struct {
	stdout, stderr io.Writer
	log            *slog.Logger
}

// command is one subcommand. setup defines its flags on fs and returns the
// function that runs it once fs is parsed.
type command struct {
	name    string
	summary string
	setup   func(fs *flag.FlagSet, e *env) func(ctx context.Context) int
}

// commands lists the subcommands in help order.
func commands() []command {
	return []command{
		{"dev", "run the control plane and one edge in one process, for local use", setupDev},
		{"control", "run the control plane (REST API, config distribution, certificates)", setupControl},
		{"edge", "run an edge (authoritative DNS, HTTP and HTTPS proxy, tunnels)", setupEdge},
		{"connector", "run a tunnel connector next to a private service", setupConnector},
		{"keygen", "write a new config signing key pair", setupKeygen},
		{"check-config", "check a config file as an edge would load it", setupCheckConfig},
		{"token new", "print a new admin API token and its token file line", setupTokenNew},
		{"audit verify", "check the hash chain of an audit log", setupAuditVerify},
		{"version", "print version information", setupVersion},
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	go func() {
		<-ctx.Done()
		stop() // a second signal kills the process at once
	}()
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// run runs the command line args (without the program name) and returns
// the exit code. ctx ending asks a running command to shut down.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return exitUsage
	}
	name, rest := args[0], args[1:]
	switch name {
	case "help", "-h", "-help", "--help":
		return help(rest, stdout, stderr)
	}
	if len(rest) > 0 { // two-word commands: token new, audit verify
		if _, ok := lookup(name + " " + rest[0]); ok {
			name, rest = name+" "+rest[0], rest[1:]
		}
	}
	cmd, ok := lookup(name)
	if !ok {
		fmt.Fprintf(stderr, "platform: unknown command %q\n\n", name)
		usage(stderr)
		return exitUsage
	}
	e := &env{stdout: stdout, stderr: stderr}
	fs := newFlagSet(cmd, stderr)
	level := fs.String("log-level", "info", "log level: debug, info, warn or error")
	runCmd := cmd.setup(fs, e)
	if err := fs.Parse(rest); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage // the flag package printed the error and usage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "platform %s: unexpected arguments: %s\n", cmd.name, strings.Join(fs.Args(), " "))
		return exitUsage
	}
	log, err := newLogger(*level, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "platform %s: %v\n", cmd.name, err)
		return exitUsage
	}
	slog.SetDefault(log) // packages that log through the default logger
	// What packages write with package log becomes debug lines: net/http
	// writes one for every HTTP/2 frame it does not know, and others that
	// quote what a peer sent, so a peer could fill the disk with them.
	slog.SetLogLoggerLevel(slog.LevelDebug)
	e.log = log
	return runCmd(ctx)
}

func lookup(name string) (command, bool) {
	for _, c := range commands() {
		if c.name == name {
			return c, true
		}
	}
	return command{}, false
}

func newFlagSet(cmd command, out io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("platform "+cmd.name, flag.ContinueOnError)
	fs.SetOutput(out)
	fs.Usage = func() {
		fmt.Fprintf(out, "usage: platform %s [flags]\n\n%s.\n\nflags:\n", cmd.name, capitalize(cmd.summary))
		fs.PrintDefaults()
	}
	return fs
}

// help prints the overview, or one command's flags.
func help(args []string, stdout, stderr io.Writer) int {
	if len(args) == 2 { // a two-word command: token new, audit verify
		if _, ok := lookup(args[0] + " " + args[1]); ok {
			args = []string{args[0] + " " + args[1]}
		}
	}
	switch len(args) {
	case 0:
		usage(stdout)
		return exitOK
	case 1:
		cmd, ok := lookup(args[0])
		if !ok {
			fmt.Fprintf(stderr, "platform help: unknown command %q\n", args[0])
			return exitUsage
		}
		fs := newFlagSet(cmd, stdout)
		fs.String("log-level", "info", "log level: debug, info, warn or error")
		cmd.setup(fs, &env{stdout: stdout, stderr: stderr})
		fs.Usage()
		return exitOK
	default:
		fmt.Fprintln(stderr, "usage: platform help [command]")
		return exitUsage
	}
}

func usage(w io.Writer) {
	fmt.Fprintf(w, "usage: platform <command> [flags]\n\ncommands:\n")
	cmds := commands()
	width := 0
	for _, c := range cmds {
		width = max(width, len(c.name))
	}
	for _, c := range cmds {
		fmt.Fprintf(w, "  %-*s  %s\n", width, c.name, c.summary)
	}
	fmt.Fprintf(w, "\nRun 'platform help <command>' for the flags of a command.\n")
}

// newLogger returns a text logger writing to w at level.
func newLogger(level string, w io.Writer) (*slog.Logger, error) {
	var l slog.Level
	if err := l.UnmarshalText([]byte(level)); err != nil {
		return nil, fmt.Errorf("invalid -log-level %q (want debug, info, warn or error)", level)
	}
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: l})), nil
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// fail logs err and returns exitFail.
func (e *env) fail(err error) int {
	e.log.Error(err.Error())
	return exitFail
}

// usageErr reports a usage error (bad or missing flags) and returns
// exitUsage.
func (e *env) usageErr(cmd, format string, args ...any) int {
	fmt.Fprintf(e.stderr, "platform %s: %s\n", cmd, fmt.Sprintf(format, args...))
	return exitUsage
}

// sortedKeys returns the keys of m, sorted.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
