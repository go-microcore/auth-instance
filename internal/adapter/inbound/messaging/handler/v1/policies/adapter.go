// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package policies

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/vmihailenco/msgpack"
	"go.microcore.dev/auth-service/pkg/domain"
	"go.microcore.dev/auth-service/pkg/port/inbound/policies"
	"go.microcore.dev/runtime/messaging"
)

type (
	// Policies defines the interface for the policies messaging handler adapter.
	Policies interface {
		Sync(ctx context.Context, _ []byte) error
	}

	// AdapterConfig provides policies messaging adapter handler configuration.
	AdapterConfig struct {
		Logger           *slog.Logger
		Service          policies.Policies
		MessagingManager messaging.Manager
	}

	// Adapter handles incoming policies delivery requests.
	Adapter struct {
		logger           *slog.Logger
		service          policies.Policies
		messagingManager messaging.Manager
	}
)

const (
	snapshotChannel = "auth:sync:policies:snapshot"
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

// Sync publishes a snapshot of policies to synchronize authorization state across replicas.
func (a *Adapter) Sync(ctx context.Context, _ []byte) error {
	// Search policies
	const limit = 100

	var items []domain.Policy

	for page := 1; ; page++ {
		results, err := a.service.SearchPolicies(
			ctx,
			policies.SearchPoliciesData{
				Pagination: policies.SearchPoliciesPaginationData{
					Page:       uint32(page),
					Limit:      limit,
					SortBy:     "created",
					Descending: false,
				},
			},
		)
		if err != nil {
			return fmt.Errorf("search policies (page %d): %w", page, err)
		}

		if len(results.Items) == 0 {
			break
		}

		items = append(items, results.Items...)
	}

	// Marshal policies
	body, err := msgpack.Marshal(items)
	if err != nil {
		return fmt.Errorf("marshal policies: %w", err)
	}

	// Sync snapshot
	if err := a.messagingManager.RawPublish(
		ctx,
		snapshotChannel,
		messaging.RawMessage{
			Descriptor: messaging.Descriptor{
				Namespace: "Authorizer",
				Resource:  "Policies",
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
