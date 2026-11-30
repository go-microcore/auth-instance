// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package bootstrap

import (
	"go.microcore.dev/runtime/config/env"
)

const (
	// DefaultServiceName is the default name of the service.
	DefaultServiceName = "microcore.dev/service/auth/instance/bootstrap"
)

type (
	// Config defines the bootstrap configuration.
	Config struct {
		ServiceName string
	}

	// TelemetryConfig defines the telemetry configuration.
	TelemetryConfig struct {
		Enabled bool
		Server  string
	}
)

// NewConfig creates and validates a bootstrap configuration.
func NewConfig() *Config {
	return &Config{
		ServiceName: env.StrDefault(
			"SERVICE_NAME",
			DefaultServiceName,
		),
	}
}
