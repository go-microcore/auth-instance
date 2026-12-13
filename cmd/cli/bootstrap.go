// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package cli

import (
	"os"

	"github.com/spf13/cobra"
	"go.microcore.dev/auth-instance/internal/app/bootstrap"
)

func newBootstrapCmd() *cobra.Command {
	return newCmd(
		"bootstrap",
		"Run bootstrap",
		bootstrap.Init,
		&bootstrap.Options{
			Output: &bootstrap.OutputOptions{
				JSON:                 false,
				JSONPretty:           false,
				Quiet:                false,
				JwtAccessPrivateKey:  "",
				JwtAccessPublicKey:   "",
				JwtRefreshPrivateKey: "",
				JwtRefreshPublicKey:  "",
				Stdout:               os.Stdout,
			},
		},
		bootstrapFlagConfig,
	)
}

func bootstrapFlagConfig(cmd *cobra.Command, options *bootstrap.Options) {
	cmd.Flags().BoolVarP(
		&options.Output.JSON,
		"json",
		"j",
		false,
		"output in JSON format to stdout, suppressing all non-JSON output "+
			"(overrides --quiet, --jwt-access-private-key-output, --jwt-access-public-key-output, "+
			"--jwt-refresh-private-key-output, --jwt-refresh-public-key-output)",
	)

	cmd.Flags().BoolVarP(
		&options.Output.JSONPretty,
		"json-pretty",
		"p",
		false,
		"output in JSON format to stdout with pretty printing (only applies if --json is set)",
	)

	cmd.Flags().BoolVarP(
		&options.Output.Quiet,
		"quiet",
		"q",
		false,
		"suppress security warning and output only the keys value",
	)

	cmd.Flags().StringVar(
		&options.Output.JwtAccessPrivateKey,
		"jwt-access-private-key-output",
		"stdout",
		"where to output the jwt access private key: use 'stdout' or 'file:/path/to/file.txt'")

	cmd.Flags().StringVar(
		&options.Output.JwtAccessPublicKey,
		"jwt-access-public-key-output",
		"stdout",
		"where to output the jwt access pripublicvate key: use 'stdout' or 'file:/path/to/file.txt'")

	cmd.Flags().StringVar(
		&options.Output.JwtRefreshPrivateKey,
		"jwt-refresh-private-key-output",
		"stdout",
		"where to output the jwt refresh private key: use 'stdout' or 'file:/path/to/file.txt'")

	cmd.Flags().StringVar(
		&options.Output.JwtRefreshPublicKey,
		"jwt-refresh-public-key-output",
		"stdout",
		"where to output the jwt refresh public key: use 'stdout' or 'file:/path/to/file.txt'")

	cmd.MarkFlagsMutuallyExclusive("json", "quiet")
	cmd.MarkFlagsMutuallyExclusive("json", "jwt-access-private-key-output")
	cmd.MarkFlagsMutuallyExclusive("json", "jwt-access-public-key-output")
	cmd.MarkFlagsMutuallyExclusive("json", "jwt-refresh-private-key-output")
	cmd.MarkFlagsMutuallyExclusive("json", "jwt-refresh-public-key-output")
}
