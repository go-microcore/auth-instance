//go:build wireinject

// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package roles

import (
	"fmt"
	"log/slog"

	"github.com/google/wire"
	"go.microcore.dev/auth-service/pkg/port/inbound/roles"
	"go.microcore.dev/runtime/log"
	"go.microcore.dev/runtime/messaging"
)

type Options struct {
	Service          roles.Roles
	MessagingManager messaging.Manager
}

func Init(opts *Options) (Roles, error) {
	wire.Build(
		newLogger,
		newAdapter,
	)
	return nil, nil
}

func newLogger() *slog.Logger {
	return log.New("adapter/inbound/messaging/handler/v1/roles")
}

func newAdapter(
	opts *Options,
	logger *slog.Logger,
) (Roles, error) {
	a, err := NewAdapter(
		&AdapterConfig{
			Logger:           logger,
			Service:          opts.Service,
			MessagingManager: opts.MessagingManager,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("new inbound adapter messaging roles: %w", err)
	}

	return a, nil
}
