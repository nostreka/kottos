package main

import (
	"os"

	"github.com/nostreka/kottos/internal/cli"
	"github.com/nostreka/kottos/internal/sandbox"
)

func main() {
	sandbox.RunInit()
	os.Exit(cli.Run(os.Args[1:], cli.IO{Out: os.Stdout, Err: os.Stderr}))
}
