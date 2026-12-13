// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package roles

import (
	"context"
	"errors"
	"fmt"

	rolesa "go.microcore.dev/auth-sdk/authorizer/roles"
	roless "go.microcore.dev/auth-service/pkg/port/inbound/roles"
)

type (
	// Config provides roles configuration.
	Config struct {
		Service roless.Roles
	}

	roles struct {
		service roless.Roles
	}
)

// NewRoles creates a new instance of the roles.
func NewRoles(
	config *Config,
) (rolesa.Roles, error) {
	// Validate
	if config == nil {
		return nil, errors.New("config is nil")
	}

	if config.Service == nil {
		return nil, errors.New("service is nil")
	}

	return &roles{
		service: config.Service,
	}, nil
}

func (r *roles) Authorize(
	ctx context.Context,
	data *rolesa.AuthorizeData,
) error {
	if data == nil {
		return errors.New("data is nil")
	}

	if err := r.service.AuthorizeRoles(
		ctx,
		roless.AuthorizeRolesData(*data),
	); err != nil {
		return fmt.Errorf("authorize roles: %w", err)
	}

	return nil
}
