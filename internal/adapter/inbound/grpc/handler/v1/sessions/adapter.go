// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package sessions

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	auditclient "go.microcore.dev/audit-sdk/client"
	authservicev1 "go.microcore.dev/auth-contract/gen/microcore/auth/service/v1"
	authcontext "go.microcore.dev/auth-sdk/context"
	"go.microcore.dev/auth-service/pkg/port/inbound/sessions"
	"google.golang.org/protobuf/types/known/emptypb"
)

type (
	// AdapterConfig provides tokens GRPC adapter handler configuration.
	AdapterConfig struct {
		Logger      *slog.Logger
		Service     sessions.Sessions
		AuditClient auditclient.Client
	}

	// Adapter handles session gRPC requests.
	Adapter struct {
		authservicev1.UnimplementedSessionsServiceServer
		logger      *slog.Logger
		service     sessions.Sessions
		auditClient auditclient.Client
	}
)

// NewAdapter creates a new instance of the adapter.
func NewAdapter(config *AdapterConfig) authservicev1.SessionsServiceServer {
	return &Adapter{
		logger:      config.Logger,
		service:     config.Service,
		auditClient: config.AuditClient,
	}
}

// TerminateCurrentSession ends the active session for the caller.
func (a *Adapter) TerminateCurrentSession(
	ctx context.Context,
	req *emptypb.Empty,
) (*emptypb.Empty, error) {
	// Get auth ctx
	authCtx, ok := authcontext.GetContext(ctx)
	if !ok {
		return nil, errors.New("get auth context")
	}

	// Terminate device session
	if err := a.service.TerminateDeviceSession(
		ctx,
		sessions.TerminateDeviceSessionData{
			AccountID: *authCtx.AccountID,
			Device:    *authCtx.Device,
		},
	); err != nil {
		a.auditClient.Log(
			ctx,
			&auditclient.WriteData{
				Operation: nil,
				Actor:     nil,
				Metadata:  nil,
				Status:    auditclient.StatusError,
				Result: map[string]any{
					"error": err.Error(),
				},
			},
		)

		return nil, fmt.Errorf("terminate device session: %w", err)
	}

	a.auditClient.Log(
		ctx,
		&auditclient.WriteData{
			Operation: nil,
			Actor:     nil,
			Metadata:  nil,
			Status:    auditclient.StatusSuccess,
			Result:    nil,
		},
	)

	return &emptypb.Empty{}, nil
}

// TerminateTargetSession ends a specific device session.
func (a *Adapter) TerminateTargetSession(
	ctx context.Context,
	req *authservicev1.TerminateTargetSessionRequest,
) (*emptypb.Empty, error) {
	// Create audit metadata
	auditmd := map[string]any{
		"device": req.GetDevice(),
	}

	// Get auth ctx
	authCtx, ok := authcontext.GetContext(ctx)
	if !ok {
		return nil, errors.New("get auth context")
	}

	// Terminate device session
	if err := a.service.TerminateDeviceSession(
		ctx,
		sessions.TerminateDeviceSessionData{
			AccountID: *authCtx.AccountID,
			Device:    req.GetDevice(),
		},
	); err != nil {
		a.auditClient.Log(
			ctx,
			&auditclient.WriteData{
				Operation: nil,
				Actor:     nil,
				Metadata:  auditmd,
				Status:    auditclient.StatusError,
				Result: map[string]any{
					"error": err.Error(),
				},
			},
		)

		return nil, fmt.Errorf("terminate device session: %w", err)
	}

	a.auditClient.Log(
		ctx,
		&auditclient.WriteData{
			Operation: nil,
			Actor:     nil,
			Metadata:  auditmd,
			Status:    auditclient.StatusSuccess,
			Result:    nil,
		},
	)

	return &emptypb.Empty{}, nil
}

// TerminateAccountSessions ends all sessions for the caller.
func (a *Adapter) TerminateAccountSessions(
	ctx context.Context,
	req *emptypb.Empty,
) (*emptypb.Empty, error) {
	// Get auth ctx
	authCtx, ok := authcontext.GetContext(ctx)
	if !ok {
		return nil, errors.New("get auth context")
	}

	// Terminate account sessions
	if err := a.service.TerminateAccountSessions(
		ctx,
		*authCtx.AccountID,
	); err != nil {
		a.auditClient.Log(
			ctx,
			&auditclient.WriteData{
				Operation: nil,
				Actor:     nil,
				Metadata:  nil,
				Status:    auditclient.StatusError,
				Result: map[string]any{
					"error": err.Error(),
				},
			},
		)

		return nil, fmt.Errorf("terminate account sessions: %w", err)
	}

	a.auditClient.Log(
		ctx,
		&auditclient.WriteData{
			Operation: nil,
			Actor:     nil,
			Metadata:  nil,
			Status:    auditclient.StatusSuccess,
			Result:    nil,
		},
	)

	return &emptypb.Empty{}, nil
}

// ListSessions returns all sessions for the caller account.
func (a *Adapter) ListSessions(
	ctx context.Context,
	req *emptypb.Empty,
) (*authservicev1.ListSessionsResponse, error) {
	// Get auth ctx
	authCtx, ok := authcontext.GetContext(ctx)
	if !ok {
		return nil, errors.New("get auth context")
	}

	// Get sessions
	items, err := a.service.ListAccountSessions(ctx, *authCtx.AccountID)
	if err != nil {
		return nil, fmt.Errorf("list account sessions: %w", err)
	}

	// Make res
	result := make([]*authservicev1.Session, len(items.Sessions))
	for i, session := range items.Sessions {
		result[i] = &authservicev1.Session{
			Device: session.Device,
			Issued: session.Issued,
			Metadata: &authservicev1.SessionMetadata{
				Location:       session.Metadata.Location,
				Ip:             session.Metadata.IP,
				UserAgent:      session.Metadata.UserAgent,
				OsFullName:     session.Metadata.OSFullName,
				OsName:         session.Metadata.OSName,
				OsVersion:      session.Metadata.OSVersion,
				Platform:       session.Metadata.Platform,
				BrowserName:    session.Metadata.BrowserName,
				BrowserVersion: session.Metadata.BrowserVersion,
				EngineName:     session.Metadata.EngineName,
				EngineVersion:  session.Metadata.EngineVersion,
			},
		}
	}

	return &authservicev1.ListSessionsResponse{
		Sessions: result,
	}, nil
}
