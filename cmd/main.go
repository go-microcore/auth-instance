// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

// Package main is the entry point for the auth-instance CLI application.
package main

import (
	"os"

	"go.microcore.dev/auth-instance/cmd/cli"
	"go.microcore.dev/runtime/shutdown"
)

func main() {
	os.Exit(shutdown.Exit(cli.Run()))
}
