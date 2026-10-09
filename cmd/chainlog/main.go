package main

import (
	"crypto/rand"
	"os"
	"time"

	"github.com/sriharifortitude/chainlog/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], cli.Env{
		Stdin:  os.Stdin,
		Stdout: os.Stdout,
		Stderr: os.Stderr,
		Now:    time.Now,
		Rand:   rand.Reader,
	}))
}
