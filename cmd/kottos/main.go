package main

import (
	"os"

	"github.com/nostreka/kottos/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], cli.IO{Out: os.Stdout, Err: os.Stderr}))
}
