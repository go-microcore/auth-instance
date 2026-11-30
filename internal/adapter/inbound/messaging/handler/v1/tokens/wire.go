//go:build wireinject

// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package tokens

import (
	"fmt"
	"log/slog"

	"github.com/google/wire"
	"go.microcore.dev/auth-service/pkg/port/inbound/tokens"
	"go.microcore.dev/runtime/log"
	"go.microcore.dev/runtime/messaging"
)

type Options struct {
	Service          tokens.Tokens
	MessagingManager messaging.Manager
}

func Init(opts *Options) (Tokens, error) {
	wire.Build(
		newLogger,
		newAdapter,
	)
	return nil, nil
}

func newLogger() *slog.Logger {
	return log.New("adapter/inbound/messaging/handler/v1/tokens")
}

func newAdapter(
	opts *Options,
	logger *slog.Logger,
) (Tokens, error) {
	a, err := NewAdapter(
		&AdapterConfig{
			Logger:           logger,
			Service:          opts.Service,
			MessagingManager: opts.MessagingManager,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("new inbound adapter messaging tokens: %w", err)
	}

	return a, nil
}
