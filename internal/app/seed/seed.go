// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package seed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	authservicev1 "go.microcore.dev/auth-contract/gen/microcore/auth/service/v1"
	"go.microcore.dev/auth-service/pkg/port/inbound/policies"
	"go.microcore.dev/auth-service/pkg/port/inbound/roles"
	"go.microcore.dev/auth-service/pkg/port/inbound/tokens"
	"go.microcore.dev/runtime/shutdown"
	"golang.org/x/term"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/types/descriptorpb"
)

const (
	outputFileDirPerm = 0o755
	outputFilePerm    = 0o600

	noAdminToken   = "(no admin token created)"
	noServiceToken = "(no service token created)"
)

// ErrInvalidFlagValue is returned when a CLI flag has an invalid value.
var ErrInvalidFlagValue = errors.New("invalid flag value")

type (
	// Seed represents a seed application.
	Seed struct {
		Options *Options
		Config  *Config
		Logger  *slog.Logger
		Service *Service
		// Templates
		keyTpl             *template.Template
		securityWarningTpl *template.Template
	}

	// Service wraps usecases.
	Service struct {
		Tokens   tokens.Tokens
		Roles    roles.Roles
		Policies policies.Policies
	}

	// Options defines seed primary options.
	Options struct {
		Name   string
		Output *OutputOptions
	}

	// OutputOptions configures output behavior for the seed.
	OutputOptions struct {
		JSON         bool
		JSONPretty   bool
		Quiet        bool
		AdminToken   string
		ServiceToken string
		Stdout       io.Writer
	}

	// OutputConfig holds writers for outputting sensitive data.
	OutputConfig struct {
		AdminTokenWriter   io.Writer
		ServiceTokenWriter io.Writer
	}

	// OutputData contains generated output data.
	OutputData struct {
		AdminServiceToken string `json:"adminToken"`
		ServiceToken      string `json:"serviceToken"`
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

// Run executes the seed application.
func (s *Seed) Run(ctx context.Context) error {
	// Set key tpl
	s.SetKeyTpl()

	// Set securityWarningTpl
	s.SetSecurityWarningTpl()

	// Output config
	outputConfig, err := s.OutputConfig(ctx)
	if err != nil {
		return fmt.Errorf("output config: %w", err)
	}

	// Create auth policies
	if err := s.CreateAuthPolicies(ctx); err != nil {
		return fmt.Errorf("create auth policies: %w", err)
	}

	// Create admin role
	if err := s.CreateAdminRole(ctx); err != nil {
		return fmt.Errorf("create admin role: %w", err)
	}

	// Create admin rule
	if err := s.CreateAdminRule(ctx); err != nil {
		return fmt.Errorf("create admin rule: %w", err)
	}

	// Create admin service token
	adminServiceToken, err := s.CreateAdminServiceToken(ctx)
	if err != nil {
		return fmt.Errorf("create admin service token: %w", err)
	}

	// Create service role
	if err := s.CreateServiceRole(ctx); err != nil {
		return fmt.Errorf("create service role: %w", err)
	}

	// Create service role rules
	if err := s.CreateServiceRules(ctx); err != nil {
		return fmt.Errorf("create service rules: %w", err)
	}

	// Create service token
	serviceToken, err := s.CreateServiceToken(ctx)
	if err != nil {
		return fmt.Errorf("create service token: %w", err)
	}

	if err := s.Output(
		outputConfig,
		&OutputData{
			AdminServiceToken: adminServiceToken,
			ServiceToken:      serviceToken,
		},
	); err != nil {
		return fmt.Errorf("output: %w", err)
	}

	s.Logger.InfoContext(ctx, "seed completed")

	return nil
}

// CreateAuthPolicies creates the auth policies if it does not exist.
func (s *Seed) CreateAuthPolicies(ctx context.Context) error {
	methods, err := s.Service.Policies.ParsePolicies(
		s.Options.Name,
		[]*descriptorpb.FileDescriptorProto{
			protodesc.ToFileDescriptorProto(authservicev1.File_microcore_auth_service_v1_roles_proto),
			protodesc.ToFileDescriptorProto(authservicev1.File_microcore_auth_service_v1_sessions_proto),
			protodesc.ToFileDescriptorProto(authservicev1.File_microcore_auth_service_v1_tokens_proto),
			protodesc.ToFileDescriptorProto(authservicev1.File_microcore_auth_service_v1_policies_proto),
		},
	)
	if err != nil {
		return fmt.Errorf("parse proto: %w", err)
	}

	for _, data := range methods {
		// Search service rule
		if res, err := s.Service.Policies.SearchPolicies(
			ctx,
			policies.SearchPoliciesData{
				Filter: policies.SearchPoliciesFilterData{
					ID:        nil,
					Service:   []string{data.Service},
					Namespace: []string{data.Namespace},
					Resource:  []string{data.Resource},
					Action:    []string{data.Action},
				},
			},
		); err != nil {
			return fmt.Errorf("failed to search policy: %w", err)
		} else if len(res.Items) == 0 {
			// Create policy
			policy, err := s.Service.Policies.CreatePolicy(
				ctx,
				data,
			)
			if err != nil {
				return fmt.Errorf("failed to create policy: %w", err)
			}

			s.Logger.InfoContext(
				ctx,
				"policy created",
				slog.String("id", policy.ID.String()),
				slog.String("service", policy.Service),
				slog.String("namespace", policy.Namespace),
				slog.String("resource", policy.Resource),
				slog.String("action", policy.Action),
				slog.String("access", string(policy.Access)),
				slog.String("require_mfa", string(policy.RequireMFA)),
				slog.String("token_type", string(policy.TokenType)),
			)
		}
	}

	return nil
}

// OutputConfig prepares writers for each key based on output options.
func (s *Seed) OutputConfig(ctx context.Context) (*OutputConfig, error) {
	config := &OutputConfig{
		AdminTokenWriter:   nil,
		ServiceTokenWriter: nil,
	}

	if s.Options.Output.JSON {
		s.Logger.InfoContext(ctx, "outputting in JSON format to stdout")
		return config, nil
	}

	var err error

	// admin token
	if config.AdminTokenWriter, err = s.OutputFlagWriter(
		ctx,
		&OutputFlagWriterConfig{
			Output: s.Options.Output.AdminToken,
			Field:  "admin token",
			Flag:   "admin-token-output",
		},
	); err != nil {
		return nil, fmt.Errorf("admin token writer : %w", err)
	}

	// service token
	if config.ServiceTokenWriter, err = s.OutputFlagWriter(
		ctx,
		&OutputFlagWriterConfig{
			Output: s.Options.Output.ServiceToken,
			Field:  "service token",
			Flag:   "service-token-output",
		},
	); err != nil {
		return nil, fmt.Errorf("service token writer : %w", err)
	}

	return config, nil
}

// OutputFlagWriter returns an [io.Writer] for a key, either stdout or file.
func (s *Seed) OutputFlagWriter(
	ctx context.Context,
	config *OutputFlagWriterConfig,
) (io.Writer, error) {
	switch {
	case config.Output == "" || config.Output == "stdout":
		s.Logger.InfoContext(
			ctx,
			config.Field,
			slog.String("output", "stdout"),
			slog.Bool("quiet", s.Options.Output.Quiet),
		)

		return s.Options.Output.Stdout, nil

	case strings.HasPrefix(config.Output, "file:"):
		return s.openOutputFile(ctx, config)
	default:
		return nil, fmt.Errorf("%w: --%s=%s", ErrInvalidFlagValue, config.Flag, config.Output)
	}
}

// Output writes keys to the configured writers or JSON output.
func (s *Seed) Output(config *OutputConfig, data *OutputData) error {
	switch {
	case s.Options.Output.JSON:
		return s.outputJSONHandler(data)
	case s.Options.Output.Quiet:
		return s.outputQuietHandler(config, data)
	default:
		return s.outputDefaultHandler(config, data)
	}
}

// OutputQuietWrite prints a value quietly to the given writer.
func (s *Seed) OutputQuietWrite(w io.Writer, str string) error {
	fn := fmt.Fprintln
	if w != s.Options.Output.Stdout {
		fn = fmt.Fprint
	}

	if _, err := fn(w, str); err != nil {
		return fmt.Errorf("exec: %w", err)
	}

	return nil
}

// SetKeyTpl initializes the template used to render key output
// with name, description, value, and separator formatting.
func (s *Seed) SetKeyTpl() {
	s.keyTpl = template.Must(template.New("keyOutput").Parse(`{{.Sep}}
{{.Name}}

{{.Description}}

{{.Value}}
{{.Sep}}`))
}

// SetSecurityWarningTpl initializes the template used to display
// a one-time security warning for sensitive output.
func (s *Seed) SetSecurityWarningTpl() {
	s.securityWarningTpl = template.Must(template.New("securityWarningOutput").Parse(
		`{{.Sep}}
SECURITY WARNING!

The following output contains highly sensitive information intended for the operator only. ` +
			`This data is displayed ONCE and must be stored securely. Do NOT share it, commit it to ` +
			`version control, or expose it in logs, CI systems, or monitoring tools.
{{.Sep}}`,
	))
}

// CreateAdminServiceToken creates or retrieves the admin service token.
func (s *Seed) CreateAdminServiceToken(ctx context.Context) (string, error) {
	adminServiceToken := noAdminToken

	// Search admin service token
	if res, err := s.Service.Tokens.SearchServiceTokens(
		ctx,
		tokens.SearchServiceTokenData{
			Name: []string{s.Config.Admin.Token.Name},
		},
	); err != nil {
		return "", fmt.Errorf("failed to search admin service token: %w", err)
	} else if len(res.Tokens) == 0 {
		// Create admin service token
		token, err := s.Service.Tokens.IssueServiceToken(
			ctx,
			tokens.IssueServiceTokenData{
				Name:        s.Config.Admin.Token.Name,
				Roles:       []string{s.Config.Admin.Role.ID},
				Description: s.Config.Admin.Token.Description,
			},
		)
		if err != nil {
			return "", fmt.Errorf("failed to create admin service token: %w", err)
		}

		s.Logger.InfoContext(
			ctx,
			"admin service token created",
			slog.String("name", s.Config.Admin.Token.Name),
			slog.String("role", s.Config.Admin.Role.ID),
			slog.String("description", s.Config.Admin.Token.Description),
		)

		adminServiceToken = token.Secret
	}

	return adminServiceToken, nil
}

// CreateAdminRole creates the admin role if it does not exist.
func (s *Seed) CreateAdminRole(ctx context.Context) error {
	// Search admin role
	if res, err := s.Service.Roles.SearchRoles(
		ctx,
		roles.SearchRolesData{
			ID:        []string{s.Config.Admin.Role.ID},
			Name:      nil,
			IsSystem:  nil,
			IsService: nil,
		},
	); err != nil {
		return fmt.Errorf("failed to search admin role: %w", err)
	} else if len(res.Roles) == 0 {
		// Create admin role
		if _, err := s.Service.Roles.CreateRole(
			ctx,
			roles.CreateRoleData{
				ID:          s.Config.Admin.Role.ID,
				Name:        s.Config.Admin.Role.Name,
				Description: s.Config.Admin.Role.Description,
				IsSystem:    true,
				IsService:   false,
			},
		); err != nil {
			return fmt.Errorf("failed to create admin role: %w", err)
		}

		s.Logger.InfoContext(
			ctx,
			"admin role created",
			slog.String("id", s.Config.Admin.Role.ID),
			slog.String("name", s.Config.Admin.Role.Name),
			slog.String("description", s.Config.Admin.Role.Description),
			slog.Bool("system_flag", true),
			slog.Bool("service_flag", false),
		)
	}

	return nil
}

// CreateAdminRule creates the admin rule if it does not exist.
func (s *Seed) CreateAdminRule(ctx context.Context) error {
	// Search admin rule
	if res, err := s.Service.Roles.SearchRules(
		ctx,
		roles.SearchRulesData{
			ID:        nil,
			RoleID:    []string{s.Config.Admin.Role.ID},
			Service:   []string{s.Config.Admin.Rule.Service},
			Namespace: []string{s.Config.Admin.Rule.Namespace},
			Resource:  []string{s.Config.Admin.Rule.Resource},
			Action:    []string{s.Config.Admin.Rule.Action},
		},
	); err != nil {
		return fmt.Errorf("failed to search admin rule: %w", err)
	} else if len(res.Rules) == 0 {
		// Create admin rule
		if _, err := s.Service.Roles.CreateRule(
			ctx,
			roles.CreateRuleData{
				RoleID:    s.Config.Admin.Role.ID,
				Service:   s.Config.Admin.Rule.Service,
				Namespace: s.Config.Admin.Rule.Namespace,
				Resource:  s.Config.Admin.Rule.Resource,
				Action:    s.Config.Admin.Rule.Action,
			},
		); err != nil {
			return fmt.Errorf("failed to create admin rule: %w", err)
		}

		s.Logger.InfoContext(
			ctx,
			"admin rule created",
			slog.String("role", s.Config.Admin.Role.ID),
			slog.String("service", s.Config.Admin.Rule.Service),
			slog.String("namespace", s.Config.Admin.Rule.Namespace),
			slog.String("resource", s.Config.Admin.Rule.Resource),
			slog.String("action", s.Config.Admin.Rule.Action),
		)
	}

	return nil
}

// CreateServiceRole creates the service role if it does not exist.
func (s *Seed) CreateServiceRole(ctx context.Context) error {
	// Search service role
	if res, err := s.Service.Roles.SearchRoles(
		ctx,
		roles.SearchRolesData{
			ID:        []string{s.Config.Service.RoleID},
			Name:      nil,
			IsSystem:  nil,
			IsService: nil,
		},
	); err != nil {
		return fmt.Errorf("failed to search service role: %w", err)
	} else if len(res.Roles) == 0 {
		// Create service role
		if _, err := s.Service.Roles.CreateRole(
			ctx,
			roles.CreateRoleData{
				ID:          s.Config.Service.RoleID,
				Name:        s.Config.Service.RoleName,
				Description: s.Config.Service.RoleDesc,
				IsSystem:    true,
				IsService:   true,
			},
		); err != nil {
			return fmt.Errorf("failed to create service role: %w", err)
		}

		s.Logger.InfoContext(
			ctx,
			"service role created",
			slog.String("id", s.Config.Service.RoleID),
			slog.String("name", s.Config.Service.RoleName),
			slog.String("description", s.Config.Service.RoleDesc),
			slog.Bool("system_flag", true),
			slog.Bool("service_flag", true),
		)
	}

	return nil
}

// CreateServiceRules configures access rules for the internal service role.
func (s *Seed) CreateServiceRules(ctx context.Context) error {
	for _, rule := range []roles.CreateRuleData{
		// Audit
		{
			RoleID:    s.Config.Service.RoleID,
			Service:   "Audit",
			Namespace: "Logs",
			Resource:  "Log",
			Action:    "Create",
		},
	} {
		// Search service rule
		if res, err := s.Service.Roles.SearchRules(
			ctx,
			roles.SearchRulesData{
				ID:        nil,
				RoleID:    []string{rule.RoleID},
				Service:   []string{rule.Service},
				Namespace: []string{rule.Namespace},
				Resource:  []string{rule.Resource},
				Action:    []string{rule.Action},
			},
		); err != nil {
			return fmt.Errorf("failed to search service rule: %w", err)
		} else if len(res.Rules) == 0 {
			// Create service rule
			if _, err := s.Service.Roles.CreateRule(
				ctx,
				rule,
			); err != nil {
				return fmt.Errorf("failed to create service rule: %w", err)
			}

			s.Logger.InfoContext(
				ctx,
				"service rule created",
				slog.String("role", rule.RoleID),
				slog.String("service", rule.Service),
				slog.String("namespace", rule.Namespace),
				slog.String("resource", rule.Resource),
				slog.String("action", rule.Action),
			)
		}
	}

	return nil
}

// CreateServiceToken creates or retrieves the service token.
func (s *Seed) CreateServiceToken(ctx context.Context) (string, error) {
	serviceToken := noServiceToken

	// Search service token
	if res, err := s.Service.Tokens.SearchServiceTokens(
		ctx,
		tokens.SearchServiceTokenData{
			Name: []string{s.Config.Service.TokenName},
		},
	); err != nil {
		return "", fmt.Errorf("failed to search service token: %w", err)
	} else if len(res.Tokens) == 0 {
		// Create service token
		token, err := s.Service.Tokens.IssueServiceToken(
			ctx,
			tokens.IssueServiceTokenData{
				Name:        s.Config.Service.TokenName,
				Roles:       []string{s.Config.Service.RoleID},
				Description: s.Config.Service.TokenDesc,
			},
		)
		if err != nil {
			return "", fmt.Errorf("failed to create service token: %w", err)
		}

		s.Logger.InfoContext(
			ctx,
			"service token created",
			slog.String("name", s.Config.Service.TokenName),
			slog.String("role", s.Config.Service.RoleID),
			slog.String("description", s.Config.Service.TokenDesc),
		)

		serviceToken = token.Secret
	}

	return serviceToken, nil
}

func (s *Seed) outputJSONHandler(data *OutputData) error {
	if err := s.outputJSON(data); err != nil {
		return fmt.Errorf("output json: %w", err)
	}

	return nil
}

func (s *Seed) outputQuietHandler(config *OutputConfig, data *OutputData) error {
	if err := s.outputQuietPrint(config, data); err != nil {
		return fmt.Errorf("output quiet print: %w", err)
	}

	return nil
}

func (s *Seed) outputDefaultHandler(config *OutputConfig, data *OutputData) error {
	if err := s.outputSecurityWarning(); err != nil {
		return fmt.Errorf("output security warning: %w", err)
	}

	if err := s.outputPrint(config, data); err != nil {
		return fmt.Errorf("output print: %w", err)
	}

	return nil
}

func (s *Seed) outputJSON(data *OutputData) error {
	enc := json.NewEncoder(s.Options.Output.Stdout)
	if s.Options.Output.JSONPretty {
		enc.SetIndent("", "  ")
	}

	if err := enc.Encode(data); err != nil {
		return fmt.Errorf("marshal output data: %w", err)
	}

	return nil
}

func (s *Seed) outputQuietPrint(config *OutputConfig, data *OutputData) error {
	if err := s.OutputQuietWrite(config.AdminTokenWriter, data.AdminServiceToken); err != nil {
		return fmt.Errorf("output quiet print: admin token: %w", err)
	}

	if err := s.OutputQuietWrite(config.ServiceTokenWriter, data.ServiceToken); err != nil {
		return fmt.Errorf("output quiet print: service token: %w", err)
	}

	return nil
}

func (s *Seed) outputPrint(config *OutputConfig, data *OutputData) error {
	if err := s.outputKey(
		config.AdminTokenWriter,
		"ADMIN_TOKEN",
		"This token grants unrestricted administrative access to all platform services. "+
			"It is intended only for initial setup, bootstrapping, and emergency operations. "+
			"Store it securely and rotate it if compromised.",
		data.AdminServiceToken,
	); err != nil {
		return fmt.Errorf("output key: admin token: %w", err)
	}

	if err := s.outputKey(
		config.ServiceTokenWriter,
		"SERVICE_TOKEN",
		"This token is used for service-to-service authentication within the platform. "+
			"It allows trusted services to access protected APIs according to assigned roles "+
			"and permissions. Store it securely and rotate it if compromised.",
		data.ServiceToken,
	); err != nil {
		return fmt.Errorf("output key: service token: %w", err)
	}

	return nil
}

func (s *Seed) outputSecurityWarning() error {
	if err := s.securityWarningTpl.Execute(
		s.Options.Output.Stdout,
		securityWarningData{
			Sep: getSep(),
		},
	); err != nil {
		return fmt.Errorf("template execute: %w", err)
	}

	return nil
}

func (s *Seed) openOutputFile(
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

	s.Logger.InfoContext(
		ctx,
		config.Field,
		slog.String("output", "file"),
		slog.String("path", path),
		slog.Bool("quiet", s.Options.Output.Quiet),
	)

	return f, nil
}

func (s *Seed) outputKey(writer io.Writer, name, description, value string) error {
	if err := s.keyTpl.Execute(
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
