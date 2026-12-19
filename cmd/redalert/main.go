package main

import (
	"os"

	"github.com/redalert/redalert/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:]))
}
