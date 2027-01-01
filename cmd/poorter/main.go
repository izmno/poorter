package main

import (
	"flag"
	"fmt"
	"io"
	"os"
)

var commands = []string{
	"check-config",
	"keys",
	"migrate",
	"serve",
	"user",
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, os.LookupEnv))
}

func run(args []string, stdout, stderr io.Writer, lookup envLookup) int {
	if len(args) == 0 {
		printCommands(stderr)
		return 1
	}
	switch args[0] {
	case "check-config":
		return runCheckConfig(args[1:], stdout, stderr, lookup)
	case "migrate":
		return runMigrate(args[1:], stdout, stderr, lookup)
	case "keys":
		return runKeys(args[1:], stdout, stderr, lookup)
	case "serve":
		return runServe(args[1:], stdout, stderr, lookup)
	case "user":
		return runUser(args[1:], stdout, stderr, lookup)
	default:
		printCommands(stderr)
		return 1
	}
}

func printCommands(w io.Writer) {
	_, _ = fmt.Fprintln(w, "commands:")
	for _, name := range commands {
		_, _ = fmt.Fprintf(w, "  %s\n", name)
	}
}

func runCheckConfig(args []string, stdout, stderr io.Writer, lookup envLookup) int {
	fs := flag.NewFlagSet("check-config", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to the YAML config file")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "check-config: unexpected argument")
		return 1
	}
	if *configPath == "" {
		_, _ = fmt.Fprintln(stderr, "check-config: missing --config")
		return 1
	}
	if _, err := LoadConfig(*configPath, lookup); err != nil {
		_, _ = fmt.Fprintln(stderr, err.Error())
		return 1
	}
	_, _ = fmt.Fprintln(stdout, "config ok")
	return 0
}
