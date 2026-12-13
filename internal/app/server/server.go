// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package server

import (
	"context"
	"fmt"
	"log/slog"

	authservicev1 "go.microcore.dev/auth-contract/gen/microcore/auth/service/v1"
	policiesmessaging "go.microcore.dev/auth-instance/internal/adapter/inbound/messaging/handler/v1/policies"
	rolesmessaging "go.microcore.dev/auth-instance/internal/adapter/inbound/messaging/handler/v1/roles"
	tokensmessaging "go.microcore.dev/auth-instance/internal/adapter/inbound/messaging/handler/v1/tokens"
	policiesprojection "go.microcore.dev/auth-service/pkg/port/outbound/policies/projection"
	policiesreconciler "go.microcore.dev/auth-service/pkg/port/outbound/policies/reconciler"
	policiessync "go.microcore.dev/auth-service/pkg/port/outbound/policies/sync"
	rolesprojection "go.microcore.dev/auth-service/pkg/port/outbound/roles/projection"
	rolesreconciler "go.microcore.dev/auth-service/pkg/port/outbound/roles/reconciler"
	rolessync "go.microcore.dev/auth-service/pkg/port/outbound/roles/sync"
	controllerclientworker "go.microcore.dev/controller-sdk/client/worker"
	"go.microcore.dev/runtime/messaging"
	"go.microcore.dev/runtime/shutdown"
	grpcserver "go.microcore.dev/runtime/transport/grpc/server"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

const (
	authMessagingSyncChannel = "auth:sync"
)

type (
	// Server represents a server application.
	Server struct {
		Config     *Config
		Options    *Options
		Logger     *slog.Logger
		Controller *Controller
		Transport  *Transport
		Roles      *Roles
		Policies   *Policies
	}

	// Controller wraps controller.
	Controller struct {
		Worker controllerclientworker.Worker
	}

	// Transport wraps transport.
	Transport struct {
		GRPC      *GRPCTransport
		Messaging *MessagingTransport
	}

	// GRPCTransport wraps GRPC transport.
	GRPCTransport struct {
		ServerManager grpcserver.Manager
		HealthServer  *health.Server
		Handler       *GRPCTransportHandler
	}

	// GRPCTransportHandler wraps handlers.
	GRPCTransportHandler struct {
		Roles    authservicev1.RolesServiceServer
		Sessions authservicev1.SessionsServiceServer
		Tokens   authservicev1.TokensServiceServer
		Policies authservicev1.PoliciesServiceServer
	}

	// MessagingTransport wraps the messaging transport configuration.
	MessagingTransport struct {
		Manager messaging.Manager
		Handler *MessagingTransportHandler
	}

	// MessagingTransportHandler wraps the messaging handlers.
	MessagingTransportHandler struct {
		Roles    rolesmessaging.Roles
		Tokens   tokensmessaging.Tokens
		Policies policiesmessaging.Policies
	}

	// Roles wraps roles components.
	Roles struct {
		Projection rolesprojection.Projection
		Reconciler rolesreconciler.Reconciler
		Sync       rolessync.Sync
	}

	// Policies wraps policies components.
	Policies struct {
		Projection policiesprojection.Projection
		Reconciler policiesreconciler.Reconciler
		Sync       policiessync.Sync
	}

	// Options defines server primary options.
	Options struct {
		Name    string
		Version string
	}
)

// Run executes the server application.
func (s *Server) Run(ctx context.Context) error {
	// Run the controller instance worker.
	// It registers the service instance with the Controller Service, maintains its heartbeat,
	// and automatically re-registers the instance if the Controller Service no longer has it.
	s.Controller.Worker.Run(ctx)

	// Rebuild roles projection
	s.Roles.Reconciler.Run(ctx, s.Roles.Projection.Build)
	s.Roles.Sync.SubRolesUpdate(ctx, s.Roles.Projection.Build)

	// Rebuild policies projection
	s.Policies.Reconciler.Run(ctx, s.Policies.Projection.Build)
	s.Policies.Sync.SubPoliciesUpdate(ctx, s.Policies.Projection.Build)

	// Setup messaging routing
	if err := s.SetupMessagingRouting(ctx); err != nil {
		return shutdown.NewExitReason(shutdown.ExitUnavailable, err)
	}

	// Setup grpc routing
	s.SetupGRPCRouting()

	// Up grpc server
	go s.Transport.GRPC.ServerManager.Up()

	// Set serving health status
	s.Transport.GRPC.HealthServer.SetServingStatus(
		"",
		healthpb.HealthCheckResponse_SERVING,
	)

	// Wait graceful shutdown
	code := shutdown.Wait()

	// Set not serving health status
	s.Transport.GRPC.HealthServer.SetServingStatus(
		"",
		healthpb.HealthCheckResponse_NOT_SERVING,
	)

	return shutdown.NewExitReason(code)
}

// SetupGRPCRouting registers all GRPC handlers for the server.
func (s *Server) SetupGRPCRouting() {
	// Roles service
	authservicev1.RegisterRolesServiceServer(
		s.Transport.GRPC.ServerManager.Core(),
		s.Transport.GRPC.Handler.Roles,
	)

	// Sessions service
	authservicev1.RegisterSessionsServiceServer(
		s.Transport.GRPC.ServerManager.Core(),
		s.Transport.GRPC.Handler.Sessions,
	)

	// Tokens service
	authservicev1.RegisterTokensServiceServer(
		s.Transport.GRPC.ServerManager.Core(),
		s.Transport.GRPC.Handler.Tokens,
	)

	// Policies service
	authservicev1.RegisterPoliciesServiceServer(
		s.Transport.GRPC.ServerManager.Core(),
		s.Transport.GRPC.Handler.Policies,
	)
}

// SetupMessagingRouting initializes readers and subscriptions.
func (s *Server) SetupMessagingRouting(ctx context.Context) error {
	router, err := messaging.NewRouter(authMessagingSyncChannel)
	if err != nil {
		return fmt.Errorf("init messaging auth router: %w", err)
	}

	router.WithMiddlewares(
		messaging.RecoveryMiddleware,
		messaging.LoggingMiddleware,
		messaging.ErrorsMiddleware,
	)

	if err := router.RegisterHandler(
		messaging.WithDescriptor(
			messaging.Descriptor{
				Namespace: "Authorizer",
				Resource:  "Roles",
				Action:    "Sync",
			},
		),
		messaging.WithRawHandler(s.Transport.Messaging.Handler.Roles.Sync),
	); err != nil {
		return fmt.Errorf("register roles sync handler: %w", err)
	}

	if err := router.RegisterHandler(
		messaging.WithDescriptor(
			messaging.Descriptor{
				Namespace: "Authorizer",
				Resource:  "Tokens",
				Action:    "Sync",
			},
		),
		messaging.WithRawHandler(s.Transport.Messaging.Handler.Tokens.Sync),
	); err != nil {
		return fmt.Errorf("register tokens sync handler: %w", err)
	}

	if err := router.RegisterHandler(
		messaging.WithDescriptor(
			messaging.Descriptor{
				Namespace: "Authorizer",
				Resource:  "Policies",
				Action:    "Sync",
			},
		),
		messaging.WithRawHandler(s.Transport.Messaging.Handler.Policies.Sync),
	); err != nil {
		return fmt.Errorf("register policies sync handler: %w", err)
	}

	if err := s.Transport.Messaging.Manager.Subscribe(
		ctx,
		router,
	); err != nil {
		return fmt.Errorf("init messaging auth router subscribe: %w", err)
	}

	return nil
}
