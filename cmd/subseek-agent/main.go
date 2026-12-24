package main

import (
	"fmt"
	"os"
)

// Version is injected at build time via -ldflags "-X main.Version=...".
var Version = "0.1.0-dev"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "subseek-agent: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) > 0 && args[0] == "version" {
		fmt.Println("subseek-agent " + Version)
		return nil
	}
	fmt.Println("subseek-agent " + Version + " (skeleton initialized)")
	return nil
}
