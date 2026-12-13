//go:build wireinject

// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package policies

import (
	"log/slog"

	"github.com/google/wire"
	auditclient "go.microcore.dev/audit-sdk/client"
	authservicev1 "go.microcore.dev/auth-contract/gen/microcore/auth/service/v1"
	"go.microcore.dev/auth-service/pkg/port/inbound/policies"
	"go.microcore.dev/runtime/log"
)

type Options struct {
	AuditClient auditclient.Client
	Service     policies.Policies
}

func Init(opts *Options) (authservicev1.PoliciesServiceServer, error) {
	wire.Build(
		newLogger,
		newHandler,
	)
	return nil, nil
}

func newLogger() *slog.Logger {
	return log.New("adapter/inbound/grpc/handler/v1/policies")
}

func newHandler(
	opts *Options,
	logger *slog.Logger,
) authservicev1.PoliciesServiceServer {
	return NewAdapter(
		&AdapterConfig{
			Logger:      logger,
			Service:     opts.Service,
			AuditClient: opts.AuditClient,
		},
	)
}
