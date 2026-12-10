//go:build wireinject

// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package roles

import (
	"fmt"

	"github.com/google/wire"
	rolesa "go.microcore.dev/auth-sdk/authorizer/roles"
	roless "go.microcore.dev/auth-service/pkg/port/inbound/roles"
)

type Options struct {
	Service roless.Roles
}

func Init(opts *Options) (rolesa.Roles, error) {
	wire.Build(
		newAuthorizer,
	)
	return nil, nil
}

func newAuthorizer(
	opts *Options,
) (rolesa.Roles, error) {
	i, err := NewRoles(
		&Config{
			Service: opts.Service,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("new authorizer roles: %w", err)
	}

	return i, nil
}
