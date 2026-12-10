//go:build wireinject

// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package bootstrap

import (
	"context"
	"log/slog"

	"github.com/google/wire"
	"go.microcore.dev/runtime/log"
)

func Init(ctx context.Context, opts *Options) (*Bootstrap, error) {
	wire.Build(
		NewConfig,
		newLogger,
		newBootstrap,
	)
	return nil, nil
}

func newLogger(
	cfg *Config,
) *slog.Logger {
	return log.New(cfg.ServiceName)
}

func newBootstrap(
	options *Options,
	config *Config,
	logger *slog.Logger,
) *Bootstrap {
	return &Bootstrap{
		Options: options,
		Config:  config,
		Logger:  logger,
	}
}
