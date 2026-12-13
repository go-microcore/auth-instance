//go:build wireinject

// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package policies

import (
	"fmt"

	"github.com/google/wire"
	policiesa "go.microcore.dev/auth-sdk/authorizer/policies"
	policiess "go.microcore.dev/auth-service/pkg/port/inbound/policies"
)

type Options struct {
	Service policiess.Policies
}

func Init(opts *Options) (policiesa.Policies, error) {
	wire.Build(
		newAuthorizer,
	)
	return nil, nil
}

func newAuthorizer(
	opts *Options,
) (policiesa.Policies, error) {
	i, err := NewPolicies(
		&Config{
			Service: opts.Service,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("new authorizer policies: %w", err)
	}

	return i, nil
}
