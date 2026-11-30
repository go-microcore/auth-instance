// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package seed

import (
	"go.microcore.dev/runtime/config/env"
)

const (
	// DefaultServiceName is the default name of the seed service.
	DefaultServiceName = "microcore.dev/service/auth/instance/seed"

	// DefaultServiceRoleID is the unique identifier for the system service role.
	DefaultServiceRoleID = "auth-service"

	// DefaultServiceRoleName is the display name for the system service role.
	DefaultServiceRoleName = "Auth service"

	// DefaultServiceRoleDesc provides a detailed description of the system service role.
	DefaultServiceRoleDesc = "A system service role required for the operation of the service.  " +
		"This role includes the minimal set of permissions necessary for the service to function correctly."

	// DefaultServiceTokenName is the unique name for the system service token.
	DefaultServiceTokenName = "auth-service"

	// DefaultServiceTokenDesc provides a detailed description of the system service token.
	DefaultServiceTokenDesc = "A system token required for the service to operate. This token includes " +
		"the minimal set of permissions necessary for the service to function correctly. It is issued only " +
		"once, cannot be viewed again, and must be kept strictly confidential."

	// DefaultAdminRoleID is the ID for the admin role.
	DefaultAdminRoleID = "admin"

	// DefaultAdminRoleName is the display name for the admin role.
	DefaultAdminRoleName = "Admin"

	// DefaultAdminRoleDescription describes the admin role and its permissions.
	DefaultAdminRoleDescription = "Administrative user role that has full and unrestricted " +
		"permissions to manage all services and system resources. Users with this role have " +
		"complete access to all operations, including critical and system-level functions, " +
		"and can perform any actions without limitations. This role is intended exclusively " +
		"for trusted administrators and must be assigned with extreme caution."

	// DefaultAdminRuleService is the default rule service for the admin role.
	DefaultAdminRuleService = "*"

	// DefaultAdminRuleNamespace is the default rule namespace for the admin role.
	DefaultAdminRuleNamespace = "*"

	// DefaultAdminRuleResource is the default rule resource for the admin role.
	DefaultAdminRuleResource = "*"

	// DefaultAdminRuleAction is the default rule action for the admin role.
	DefaultAdminRuleAction = "*"

	// DefaultAdminTokenName is the name of the admin service token.
	DefaultAdminTokenName = "admin"

	// DefaultAdminTokenDescription describes the admin token and its permissions.
	DefaultAdminTokenDescription = "An administrative system token with full permissions to " +
		"manage all services and resources of the platform. It provides unrestricted access " +
		"to all operations, including critical and system-level actions. The token is issued " +
		"only once, cannot be viewed or recovered again, and must be kept in strict secrecy. " +
		"Compromise of this token results in a complete system compromise."

	// Telemetry

	// DefaultTelemetryEnabled is the default value for enabling telemetry.
	DefaultTelemetryEnabled = false

	// DefaultTelemetryServer is the default telemetry server address.
	DefaultTelemetryServer = "localhost:4317"

	// Postgres

	// DefaultPostgresHost is the default Postgres host.
	DefaultPostgresHost = "localhost"

	// DefaultPostgresPort is the default Postgres port.
	DefaultPostgresPort = "5432"

	// DefaultPostgresUser is the default Postgres user.
	DefaultPostgresUser = "postgres"

	// DefaultPostgresPassword is the default Postgres password.
	DefaultPostgresPassword = "password"

	// DefaultPostgresDB is the default Postgres database name.
	DefaultPostgresDB = "postgres"

	// DefaultPostgresSSL is the default Postgres SSL mode.
	DefaultPostgresSSL = "disable"

	// Redis

	// DefaultRedisAddr is the default Redis address.
	DefaultRedisAddr = "localhost:6379"

	// DefaultRedisPassword is the default Redis password.
	DefaultRedisPassword = "password"

	// DefaultRedisDB is the default Redis database number.
	DefaultRedisDB = 0
)

type (
	// Config defines the seed configuration.
	Config struct {
		Service   *ConfigService
		Admin     *ConfigAdmin
		Telemetry *TelemetryConfig
		Postgres  *PostgresConfig
		Redis     *RedisConfig
	}

	// ConfigService contains service configuration.
	ConfigService struct {
		Name      string
		RoleID    string
		RoleName  string
		RoleDesc  string
		TokenName string
		TokenDesc string
	}

	// ConfigAdmin contains admin-related seed configuration.
	ConfigAdmin struct {
		Role  *ConfigAdminRole // Admin role configuration.
		Rule  *ConfigAdminRule // Admin rule configuration.
		Token *ConfigAdminToken
	}

	// ConfigAdminRole defines the admin role parameters.
	ConfigAdminRole struct {
		ID          string // Unique role identifier.
		Name        string // Human-readable role name.
		Description string // Role description and permissions.
	}

	// ConfigAdminRule defines access rules for the admin role.
	ConfigAdminRule struct {
		Service   string
		Namespace string
		Resource  string
		Action    string
	}

	// ConfigAdminToken defines the service admin token parameters.
	ConfigAdminToken struct {
		Name        string // Token identifier.
		Description string // Token description and purpose.
	}

	// TelemetryConfig defines the telemetry configuration.
	TelemetryConfig struct {
		Enabled bool
		Server  string
	}

	// PostgresConfig defines the Postgres configuration.
	PostgresConfig struct {
		Host     string
		Port     string
		User     string
		Password string
		DB       string
		SSL      string
	}

	// RedisConfig defines the Redis configuration.
	RedisConfig struct {
		Addr     string
		Password string
		DB       int
	}
)

// NewConfig creates and validates a seed configuration.
func NewConfig() *Config {
	return &Config{
		Service: &ConfigService{
			Name:      env.StrDefault("SERVICE_NAME", DefaultServiceName),
			RoleID:    env.StrDefault("SERVICE_ROLE_ID", DefaultServiceRoleID),
			RoleName:  env.StrDefault("SERVICE_ROLE_NAME", DefaultServiceRoleName),
			RoleDesc:  env.StrDefault("SERVICE_ROLE_DESC", DefaultServiceRoleDesc),
			TokenName: env.StrDefault("SERVICE_TOKEN_ID", DefaultServiceTokenName),
			TokenDesc: env.StrDefault("SERVICE_TOKEN_DESC", DefaultServiceTokenDesc),
		},
		Admin: &ConfigAdmin{
			Role: &ConfigAdminRole{
				ID: env.StrDefault(
					"ADMIN_ROLE_ID",
					DefaultAdminRoleID,
				),
				Name: env.StrDefault(
					"ADMIN_ROLE_NAME",
					DefaultAdminRoleName,
				),
				Description: env.StrDefault(
					"ADMIN_ROLE_DESCRIPTION",
					DefaultAdminRoleDescription,
				),
			},
			Rule: &ConfigAdminRule{
				Service: env.StrDefault(
					"ADMIN_RULE_SERVICE",
					DefaultAdminRuleService,
				),
				Namespace: env.StrDefault(
					"ADMIN_RULE_NAMESPACE",
					DefaultAdminRuleNamespace,
				),
				Resource: env.StrDefault(
					"ADMIN_RULE_RESOURCE",
					DefaultAdminRuleResource,
				),
				Action: env.StrDefault(
					"ADMIN_RULE_ACTION",
					DefaultAdminRuleAction,
				),
			},
			Token: &ConfigAdminToken{
				Name: env.StrDefault(
					"ADMIN_TOKEN_NAME",
					DefaultAdminTokenName,
				),
				Description: env.StrDefault(
					"ADMIN_TOKEN_DESCRIPTION",
					DefaultAdminTokenDescription,
				),
			},
		},
		Telemetry: &TelemetryConfig{
			Enabled: env.BoolDefault(
				"TELEMETRY_ENABLED",
				DefaultTelemetryEnabled,
			),
			Server: env.StrDefault(
				"TELEMETRY_SERVER",
				DefaultTelemetryServer,
			),
		},
		Postgres: &PostgresConfig{
			Host: env.StrDefault(
				"POSTGRES_HOST",
				DefaultPostgresHost,
			),
			Port: env.StrDefault(
				"POSTGRES_PORT",
				DefaultPostgresPort,
			),
			User: env.StrDefault(
				"POSTGRES_USER",
				DefaultPostgresUser,
			),
			Password: env.StrDefault(
				"POSTGRES_PASSWORD",
				DefaultPostgresPassword,
			),
			DB: env.StrDefault(
				"POSTGRES_DB",
				DefaultPostgresDB,
			),
			SSL: env.StrDefault(
				"POSTGRES_SSL",
				DefaultPostgresSSL,
			),
		},
		Redis: &RedisConfig{
			Addr: env.StrDefault(
				"REDIS_ADDR",
				DefaultRedisAddr,
			),
			Password: env.StrDefault(
				"REDIS_PASSWORD",
				DefaultRedisPassword,
			),
			DB: env.IntDefault(
				"REDIS_DB",
				DefaultRedisDB,
			),
		},
	}
}
