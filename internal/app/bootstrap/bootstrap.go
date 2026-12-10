// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package bootstrap

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"text/template"

	"go.microcore.dev/runtime/shutdown"
	"golang.org/x/term"
)

const (
	outputFileDirPerm = 0o755
	outputFilePerm    = 0o600
)

// ErrInvalidFlagValue is returned when a CLI flag has an invalid value.
var ErrInvalidFlagValue = errors.New("invalid flag value")

type (
	// Bootstrap represents a bootstrap application.
	Bootstrap struct {
		Options *Options
		Config  *Config
		Logger  *slog.Logger
		// Templates
		keyTpl             *template.Template
		securityWarningTpl *template.Template
	}

	// Options defines bootstrap primary options.
	Options struct {
		Output *OutputOptions
	}

	// OutputOptions configures output behavior for keys.
	OutputOptions struct {
		JSON                 bool
		JSONPretty           bool
		Quiet                bool
		JwtAccessPrivateKey  string
		JwtAccessPublicKey   string
		JwtRefreshPrivateKey string
		JwtRefreshPublicKey  string
		Stdout               io.Writer
	}

	// OutputConfig holds writers for various sensitive keys.
	OutputConfig struct {
		JwtAccessPrivateKeyWriter  io.Writer
		JwtAccessPublicKeyWriter   io.Writer
		JwtRefreshPrivateKeyWriter io.Writer
		JwtRefreshPublicKeyWriter  io.Writer
	}

	// OutputData contains generated sensitive key values.
	OutputData struct {
		JwtAccessPrivateKey  string `json:"jwtAccessPrivateKey"`
		JwtAccessPublicKey   string `json:"jwtAccessPublicKey"`
		JwtRefreshPrivateKey string `json:"jwtRefreshPrivateKey"`
		JwtRefreshPublicKey  string `json:"jwtRefreshPublicKey"`
	}

	// OutputFlagWriterConfig holds configuration for key output destination.
	OutputFlagWriterConfig struct {
		Output string
		Field  string
		Flag   string
	}

	keyData struct {
		Sep         string
		Name        string
		Description string
		Value       string
	}

	securityWarningData struct {
		Sep string
	}
)

// Run executes the bootstrap application.
func (b *Bootstrap) Run(ctx context.Context) error {
	// Set key tpl
	b.SetKeyTpl()

	// Set securityWarningTpl
	b.SetSecurityWarningTpl()

	// Output config
	outputConfig, err := b.OutputConfig(ctx)
	if err != nil {
		return fmt.Errorf("output config: %w", err)
	}

	// Gen jwt access keys
	jwtAccessPublicKey, jwtAccessPrivateKey, err := genEd25519Key()
	if err != nil {
		return fmt.Errorf("gen jwt access keys: %w", err)
	}

	// Gen jwt refresh keys
	jwtRefreshPublicKey, jwtRefreshPrivateKey, err := genEd25519Key()
	if err != nil {
		return fmt.Errorf("gen jwt refresh keys: %w", err)
	}

	// Output
	toB64Str := base64.StdEncoding.EncodeToString

	if err := b.Output(
		outputConfig,
		&OutputData{
			JwtAccessPrivateKey:  toB64Str(jwtAccessPrivateKey),
			JwtAccessPublicKey:   toB64Str(jwtAccessPublicKey),
			JwtRefreshPrivateKey: toB64Str(jwtRefreshPrivateKey),
			JwtRefreshPublicKey:  toB64Str(jwtRefreshPublicKey),
		},
	); err != nil {
		return fmt.Errorf("output: %w", err)
	}

	b.Logger.InfoContext(ctx, "bootstrap completed")

	return nil
}

// OutputConfig prepares writers for each key based on output options.
func (b *Bootstrap) OutputConfig(ctx context.Context) (*OutputConfig, error) {
	config := &OutputConfig{
		JwtAccessPrivateKeyWriter:  nil,
		JwtAccessPublicKeyWriter:   nil,
		JwtRefreshPrivateKeyWriter: nil,
		JwtRefreshPublicKeyWriter:  nil,
	}

	if b.Options.Output.JSON {
		b.Logger.InfoContext(ctx, "outputting in JSON format to stdout")
		return config, nil
	}

	var err error

	// jwt access private key
	if config.JwtAccessPrivateKeyWriter, err = b.OutputFlagWriter(
		ctx,
		&OutputFlagWriterConfig{
			Output: b.Options.Output.JwtAccessPrivateKey,
			Field:  "jwt access private key",
			Flag:   "jwt-access-private-key-output",
		},
	); err != nil {
		return nil, fmt.Errorf("jwt access private key writer : %w", err)
	}

	// jwt access public key
	if config.JwtAccessPublicKeyWriter, err = b.OutputFlagWriter(
		ctx,
		&OutputFlagWriterConfig{
			Output: b.Options.Output.JwtAccessPublicKey,
			Field:  "jwt access public key",
			Flag:   "jwt-access-public-key-output",
		},
	); err != nil {
		return nil, fmt.Errorf("jwt access public key writer : %w", err)
	}

	// jwt refresh private key
	if config.JwtRefreshPrivateKeyWriter, err = b.OutputFlagWriter(
		ctx,
		&OutputFlagWriterConfig{
			Output: b.Options.Output.JwtRefreshPrivateKey,
			Field:  "jwt refresh private key",
			Flag:   "jwt-refresh-private-key-output",
		},
	); err != nil {
		return nil, fmt.Errorf("jwt refresh private key writer : %w", err)
	}

	// jwt refresh public key
	if config.JwtRefreshPublicKeyWriter, err = b.OutputFlagWriter(
		ctx,
		&OutputFlagWriterConfig{
			Output: b.Options.Output.JwtRefreshPublicKey,
			Field:  "jwt refresh public key",
			Flag:   "jwt-refresh-public-key-output",
		},
	); err != nil {
		return nil, fmt.Errorf("jwt refresh public key writer : %w", err)
	}

	return config, nil
}

// OutputFlagWriter returns an [io.Writer] for a key, either stdout or file.
func (b *Bootstrap) OutputFlagWriter(
	ctx context.Context,
	config *OutputFlagWriterConfig,
) (io.Writer, error) {
	switch {
	case config.Output == "" || config.Output == "stdout":
		b.Logger.InfoContext(
			ctx,
			config.Field,
			slog.String("output", "stdout"),
			slog.Bool("quiet", b.Options.Output.Quiet),
		)

		return b.Options.Output.Stdout, nil

	case strings.HasPrefix(config.Output, "file:"):
		return b.openOutputFile(ctx, config)
	default:
		return nil, fmt.Errorf("%w: --%s=%s", ErrInvalidFlagValue, config.Flag, config.Output)
	}
}

// Output writes keys to the configured writers or JSON output.
func (b *Bootstrap) Output(config *OutputConfig, data *OutputData) error {
	switch {
	case b.Options.Output.JSON:
		return b.outputJSONHandler(data)
	case b.Options.Output.Quiet:
		return b.outputQuietHandler(config, data)
	default:
		return b.outputDefaultHandler(config, data)
	}
}

// OutputQuietWrite prints a value quietly to the given writer.
func (b *Bootstrap) OutputQuietWrite(w io.Writer, s string) error {
	fn := fmt.Fprintln
	if w != b.Options.Output.Stdout {
		fn = fmt.Fprint
	}

	if _, err := fn(w, s); err != nil {
		return fmt.Errorf("exec: %w", err)
	}

	return nil
}

// SetKeyTpl initializes the template used to render key output
// with name, description, value, and separator formatting.
func (b *Bootstrap) SetKeyTpl() {
	b.keyTpl = template.Must(template.New("keyOutput").Parse(`{{.Sep}}
{{.Name}}

{{.Description}}

{{.Value}}
{{.Sep}}`))
}

// SetSecurityWarningTpl initializes the template used to display
// a one-time security warning for sensitive output.
func (b *Bootstrap) SetSecurityWarningTpl() {
	b.securityWarningTpl = template.Must(template.New("securityWarningOutput").Parse(
		`{{.Sep}}
SECURITY WARNING!

The following output contains highly sensitive information intended for the operator only. ` +
			`This data is displayed ONCE and must be stored securely. Do NOT share it, commit it to ` +
			`version control, or expose it in logs, CI systems, or monitoring tools.
{{.Sep}}`,
	))
}

func (b *Bootstrap) outputJSONHandler(data *OutputData) error {
	if err := b.outputJSON(data); err != nil {
		return fmt.Errorf("output json: %w", err)
	}

	return nil
}

func (b *Bootstrap) outputQuietHandler(config *OutputConfig, data *OutputData) error {
	if err := b.outputQuietPrint(config, data); err != nil {
		return fmt.Errorf("output quiet print: %w", err)
	}

	return nil
}

func (b *Bootstrap) outputDefaultHandler(config *OutputConfig, data *OutputData) error {
	if err := b.outputSecurityWarning(); err != nil {
		return fmt.Errorf("output security warning: %w", err)
	}

	if err := b.outputPrint(config, data); err != nil {
		return fmt.Errorf("output print: %w", err)
	}

	return nil
}

func (b *Bootstrap) outputJSON(data *OutputData) error {
	enc := json.NewEncoder(b.Options.Output.Stdout)
	if b.Options.Output.JSONPretty {
		enc.SetIndent("", "  ")
	}

	if err := enc.Encode(data); err != nil {
		return fmt.Errorf("marshal output data: %w", err)
	}

	return nil
}

func (b *Bootstrap) outputQuietPrint(config *OutputConfig, data *OutputData) error {
	if err := b.OutputQuietWrite(config.JwtAccessPrivateKeyWriter, data.JwtAccessPrivateKey); err != nil {
		return fmt.Errorf("output quiet print: jwt access private key: %w", err)
	}

	if err := b.OutputQuietWrite(config.JwtAccessPublicKeyWriter, data.JwtAccessPublicKey); err != nil {
		return fmt.Errorf("output quiet print: jwt access public key: %w", err)
	}

	if err := b.OutputQuietWrite(config.JwtRefreshPrivateKeyWriter, data.JwtRefreshPrivateKey); err != nil {
		return fmt.Errorf("output quiet print: jwt refresh private key: %w", err)
	}

	if err := b.OutputQuietWrite(config.JwtRefreshPublicKeyWriter, data.JwtRefreshPublicKey); err != nil {
		return fmt.Errorf("output quiet print: jwt refresh public key: %w", err)
	}

	return nil
}

func (b *Bootstrap) outputPrint(config *OutputConfig, data *OutputData) error {
	if err := b.outputKey(
		config.JwtAccessPrivateKeyWriter,
		"AUTH_JWT_ACCESS_PRIVATE_KEY",
		"This key is used to generate short-lived access tokens required "+
			"for API authentication and authorization. Compromise allows issuing valid tokens.",
		data.JwtAccessPrivateKey,
	); err != nil {
		return fmt.Errorf("output key: jwt access private key: %w", err)
	}

	if err := b.outputKey(
		config.JwtAccessPublicKeyWriter,
		"AUTH_JWT_ACCESS_PUBLIC_KEY",
		"This key is used to validate short-lived access tokens required "+
			"for API authentication and authorization. Compromise allows validate tokens.",
		data.JwtAccessPublicKey,
	); err != nil {
		return fmt.Errorf("output key: jwt access public key: %w", err)
	}

	if err := b.outputKey(
		config.JwtRefreshPrivateKeyWriter,
		"AUTH_JWT_REFRESH_PRIVATE_KEY",
		"This key is used to sign refresh tokens allowing access token renewal without "+
			"re-authentication. Compromise allows unlimited session renewal.",
		data.JwtRefreshPrivateKey,
	); err != nil {
		return fmt.Errorf("output key: jwt refresh private key: %w", err)
	}

	if err := b.outputKey(
		config.JwtRefreshPublicKeyWriter,
		"AUTH_JWT_REFRESH_PUBLIC_KEY",
		"This key is used to validate refresh tokens allowing access token renewal without "+
			"re-authentication. Compromise allows unlimited session renewal.",
		data.JwtRefreshPublicKey,
	); err != nil {
		return fmt.Errorf("output key: jwt refresh public key: %w", err)
	}

	return nil
}

func (b *Bootstrap) outputSecurityWarning() error {
	if err := b.securityWarningTpl.Execute(
		b.Options.Output.Stdout,
		securityWarningData{
			Sep: getSep(),
		},
	); err != nil {
		return fmt.Errorf("template execute: %w", err)
	}

	return nil
}

func (b *Bootstrap) openOutputFile(
	ctx context.Context,
	config *OutputFlagWriterConfig,
) (io.Writer, error) {
	path := strings.TrimPrefix(config.Output, "file:")
	dir := filepath.Dir(path)

	if err := os.MkdirAll(dir, outputFileDirPerm); err != nil {
		return nil, fmt.Errorf("create output directory: %w", err)
	}

	f, err := os.OpenFile(
		filepath.Clean(path),
		os.O_CREATE|os.O_WRONLY|os.O_TRUNC,
		outputFilePerm,
	)
	if err != nil {
		return nil, fmt.Errorf("create output file: %w", err)
	}

	if err := shutdown.AddHandler(func(ctx context.Context, _ int) error {
		errCh := make(chan error, 1)

		go func() { errCh <- f.Close() }()

		select {
		case <-ctx.Done():
			return ctx.Err()
		case e := <-errCh:
			return e
		}
	}); err != nil {
		return nil, fmt.Errorf("add shutdown handler: %w", err)
	}

	b.Logger.InfoContext(
		ctx,
		config.Field,
		slog.String("output", "file"),
		slog.String("path", path),
		slog.Bool("quiet", b.Options.Output.Quiet),
	)

	return f, nil
}

func (b *Bootstrap) outputKey(writer io.Writer, name, description, value string) error {
	if err := b.keyTpl.Execute(
		writer,
		keyData{
			Sep:         getSep(),
			Name:        name,
			Description: description,
			Value:       value,
		},
	); err != nil {
		return fmt.Errorf("template execute: %w", err)
	}

	return nil
}

// genEd25519Key generates a cryptographically secure ed25519 random key.
func genEd25519Key() ([]byte, []byte, error) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}

	return []byte(publicKey), []byte(privateKey), nil
}

// getSep returns the string separator.
func getSep() string {
	return strings.Repeat("-", termWidth())
}

// termWidth returns the terminal width or defaults to 80 columns.
func termWidth() int {
	defaultWidth := 80

	fd := os.Stderr.Fd()
	if uint64(fd) > uint64(^uint(0)>>1) {
		return defaultWidth
	}

	width, _, err := term.GetSize(int(fd))
	if err != nil || width <= 0 {
		width = defaultWidth
	}

	return width
}
