// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package policies

import (
	"context"
	"errors"
	"fmt"

	policiesa "go.microcore.dev/auth-sdk/authorizer/policies"
	policiess "go.microcore.dev/auth-service/pkg/port/inbound/policies"
)

type (
	// Config provides policies configuration.
	Config struct {
		Service policiess.Policies
	}

	policies struct {
		service policiess.Policies
	}
)

// NewPolicies creates a new instance of the policies.
func NewPolicies(
	config *Config,
) (policiesa.Policies, error) {
	// Validate
	if config == nil {
		return nil, errors.New("config is nil")
	}

	if config.Service == nil {
		return nil, errors.New("service is nil")
	}

	return &policies{
		service: config.Service,
	}, nil
}

func (p *policies) Authorize(
	ctx context.Context,
	data *policiesa.AuthorizeData,
) (*policiesa.Policy, error) {
	if data == nil {
		return nil, errors.New("data is nil")
	}

	policy, err := p.service.AuthorizePolicies(
		ctx,
		policiess.AuthorizePoliciesData(*data),
	)
	if err != nil {
		return nil, fmt.Errorf("authorize policies: %w", err)
	}

	if policy == nil {
		return nil, nil
	}

	return &policiesa.Policy{
		Access:     policy.Access,
		RequireMFA: policy.RequireMFA,
		TokenType:  policy.TokenType,
	}, nil
}
