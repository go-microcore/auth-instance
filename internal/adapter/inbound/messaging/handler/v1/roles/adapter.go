// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package roles

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/vmihailenco/msgpack"
	"go.microcore.dev/auth-service/pkg/port/inbound/roles"
	"go.microcore.dev/runtime/messaging"
)

type (
	// Roles defines the interface for the roles messaging handler adapter.
	Roles interface {
		Sync(ctx context.Context, _ []byte) error
	}

	// AdapterConfig provides roles messaging adapter handler configuration.
	AdapterConfig struct {
		Logger           *slog.Logger
		Service          roles.Roles
		MessagingManager messaging.Manager
	}

	// Adapter handles incoming roles delivery requests.
	Adapter struct {
		logger           *slog.Logger
		service          roles.Roles
		messagingManager messaging.Manager
	}
)

const (
	snapshotChannel = "auth:sync:roles:snapshot"
)

// NewAdapter returns a new messaging delivery adapter.
func NewAdapter(config *AdapterConfig) (*Adapter, error) {
	// Validate
	if config == nil {
		return nil, errors.New("config is nil")
	}

	if config.Logger == nil {
		return nil, errors.New("logger is nil")
	}

	if config.Service == nil {
		return nil, errors.New("service is nil")
	}

	if config.MessagingManager == nil {
		return nil, errors.New("messaging manager is nil")
	}

	return &Adapter{
		logger:           config.Logger,
		service:          config.Service,
		messagingManager: config.MessagingManager,
	}, nil
}

// Sync publishes a snapshot of roles to synchronize authorization state across replicas.
func (a *Adapter) Sync(ctx context.Context, _ []byte) error {
	// Search roles
	results, err := a.service.SearchRoles(
		ctx,
		roles.SearchRolesData{},
	)
	if err != nil {
		return fmt.Errorf("search roles: %w", err)
	}

	// Marshal roles
	body, err := msgpack.Marshal(results.Roles)
	if err != nil {
		return fmt.Errorf("marshal roles: %w", err)
	}

	// Sync snapshot
	if err := a.messagingManager.RawPublish(
		ctx,
		snapshotChannel,
		messaging.RawMessage{
			Descriptor: messaging.Descriptor{
				Namespace: "Authorizer",
				Resource:  "Roles",
				Action:    "UpdateSnapshot",
			},
			Headers: messaging.Headers{},
			Body:    body,
		},
	); err != nil {
		return fmt.Errorf("update snapshot: %w", err)
	}

	return nil
}
