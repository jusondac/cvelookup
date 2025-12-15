package main

import (
	"cve-lookup/ui"
	"fmt"
	"os"
)

func main() {
	app := ui.NewApp()

	if err := app.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}
