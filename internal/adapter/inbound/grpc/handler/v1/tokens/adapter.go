// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package tokens

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/google/uuid"
	auditclient "go.microcore.dev/audit-sdk/client"
	authservicev1 "go.microcore.dev/auth-contract/gen/microcore/auth/service/v1"
	authcontext "go.microcore.dev/auth-sdk/context"
	"go.microcore.dev/auth-service/pkg/domain"
	"go.microcore.dev/auth-service/pkg/port/inbound/tokens"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type (
	// AdapterConfig provides tokens GRPC adapter handler configuration.
	AdapterConfig struct {
		Logger      *slog.Logger
		Service     tokens.Tokens
		AuditClient auditclient.Client
	}

	// Adapter handles token gRPC requests.
	Adapter struct {
		authservicev1.UnimplementedTokensServiceServer
		logger      *slog.Logger
		service     tokens.Tokens
		auditClient auditclient.Client
	}
)

// NewAdapter creates a new instance of the adapter.
func NewAdapter(config *AdapterConfig) authservicev1.TokensServiceServer {
	return &Adapter{
		logger:      config.Logger,
		service:     config.Service,
		auditClient: config.AuditClient,
	}
}

// Tokens

// IssueTokens issues a new access and refresh pair.
func (a *Adapter) IssueTokens(
	ctx context.Context,
	req *authservicev1.IssueTokensRequest,
) (*authservicev1.IssueTokensResponse, error) {
	// Create audit metadata
	auditmd := map[string]any{
		"account_id": req.GetAccountId(),
		"roles": func() []any {
			v := req.GetRoles()

			r := make([]any, len(v))
			for i, value := range v {
				r[i] = value
			}

			return r
		}(),
		"mfa_required": req.GetMfaRequired(),
		"device":       req.GetDevice(),
	}

	var metadata domain.SessionMetadata
	if req.GetMetadata() != nil {
		metadata.Location = req.GetMetadata().GetLocation()
		metadata.IP = req.GetMetadata().GetIp()
		metadata.UserAgent = req.GetMetadata().GetUserAgent()
		metadata.OSFullName = req.GetMetadata().GetOsFullName()
		metadata.OSName = req.GetMetadata().GetOsName()
		metadata.OSVersion = req.GetMetadata().GetOsVersion()
		metadata.Platform = req.GetMetadata().GetPlatform()
		metadata.Model = req.GetMetadata().GetModel()
		metadata.BrowserName = req.GetMetadata().GetBrowserName()
		metadata.BrowserVersion = req.GetMetadata().GetBrowserVersion()
		metadata.EngineName = req.GetMetadata().GetEngineName()
		metadata.EngineVersion = req.GetMetadata().GetEngineVersion()
	}

	// Issue tokens
	res, err := a.service.IssueTokens(
		ctx,
		tokens.IssueTokensData{
			AccountID:   req.GetAccountId(),
			Roles:       req.GetRoles(),
			MFARequired: req.GetMfaRequired(),
			Device:      req.GetDevice(),
			Metadata:    metadata,
		},
	)
	if err != nil {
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

		return nil, fmt.Errorf("issue tokens: %w", err)
	}

	a.auditClient.Log(
		ctx,
		&auditclient.WriteData{
			Operation: nil,
			Actor:     nil,
			Metadata:  auditmd,
			Status:    auditclient.StatusSuccess,
			Result: map[string]any{
				"mfa_required": res.MFARequired,
				"new_device":   res.NewDevice,
			},
		},
	)

	return &authservicev1.IssueTokensResponse{
		Access:      res.Access,
		Refresh:     res.Refresh,
		MfaRequired: res.MFARequired,
		NewDevice:   res.NewDevice,
	}, nil
}

// RenewTokens rotates the refresh token and returns the next pair.
func (a *Adapter) RenewTokens(
	ctx context.Context,
	req *authservicev1.RenewTokensRequest,
) (*authservicev1.RenewTokensResponse, error) {
	// Renew tokens
	res, err := a.service.RenewTokens(
		ctx,
		req.GetRefreshToken(),
	)
	if err != nil {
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

		return nil, fmt.Errorf("renew tokens: %w", err)
	}

	a.auditClient.Log(
		ctx,
		&auditclient.WriteData{
			Operation: nil,
			Actor:     nil,
			Metadata:  nil,
			Status:    auditclient.StatusSuccess,
			Result: map[string]any{
				"mfa_required": res.MFARequired,
			},
		},
	)

	return &authservicev1.RenewTokensResponse{
		Access:      res.Access,
		Refresh:     res.Refresh,
		MfaRequired: res.MFARequired,
	}, nil
}

// ParseToken decodes and validates the caller token.
func (a *Adapter) ParseToken(
	ctx context.Context,
	req *emptypb.Empty,
) (*authservicev1.ParseTokenResponse, error) {
	// Get auth ctx
	authCtx, ok := authcontext.GetContext(ctx)
	if !ok {
		return nil, errors.New("get auth context")
	}

	// Validate token
	res, err := a.service.ParseToken(
		ctx,
		authCtx.Token,
	)
	if err != nil {
		return nil, fmt.Errorf("parse token: %w", err)
	}

	var expires *timestamppb.Timestamp
	if res.Expires != nil {
		expires = timestamppb.New(*res.Expires)
	}

	return &authservicev1.ParseTokenResponse{
		Token: &authservicev1.Token{
			Id:          res.ID.String(),
			Type:        authservicev1.TokenType(authservicev1.TokenType_value[string(res.TokenType)]),
			AccountId:   res.AccountID,
			ServiceId:   res.ServiceID,
			Device:      res.Device,
			Roles:       res.Roles,
			MfaRequired: res.MFARequired,
			Expires:     expires,
			Issued:      timestamppb.New(authCtx.Issued),
			Issuer:      res.Issuer,
			Audience:    res.Audience,
		},
	}, nil
}

// Service tokens

// IssueServiceToken creates a service token with the provided metadata.
func (a *Adapter) IssueServiceToken(
	ctx context.Context,
	req *authservicev1.IssueServiceTokenRequest,
) (*authservicev1.IssueServiceTokenResponse, error) {
	// Create audit metadata
	auditmd := map[string]any{
		"name": req.GetName(),
		"roles": func() []any {
			v := req.GetRoles()

			r := make([]any, len(v))
			for i, value := range v {
				r[i] = value
			}

			return r
		}(),
		"description": req.GetDescription(),
	}

	// Issue service token
	res, err := a.service.IssueServiceToken(
		ctx,
		tokens.IssueServiceTokenData{
			Name:        req.GetName(),
			Roles:       req.GetRoles(),
			Description: req.GetDescription(),
		},
	)
	if err != nil {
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

		return nil, fmt.Errorf("issue service token: %w", err)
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

	return &authservicev1.IssueServiceTokenResponse{
		Secret: res.Secret,
		Token: &authservicev1.ServiceToken{
			Id:          res.Token.ID.String(),
			Name:        res.Token.Name,
			Roles:       res.Token.Roles,
			Description: res.Token.Description,
			Created:     timestamppb.New(res.Token.Created),
		},
	}, nil
}

// SearchServiceTokens lists service tokens matching the input filters.
func (a *Adapter) SearchServiceTokens(
	ctx context.Context,
	req *authservicev1.SearchServiceTokensRequest,
) (*authservicev1.SearchServiceTokensResponse, error) {
	// Parse id
	id := make([]uuid.UUID, len(req.GetId()))
	for i, s := range req.GetId() {
		v, err := uuid.Parse(s)
		if err != nil {
			return nil, ErrInvalidID
		}

		id[i] = v
	}

	// Search service tokens
	results, err := a.service.SearchServiceTokens(
		ctx,
		tokens.SearchServiceTokenData{
			ID:   id,
			Name: req.GetName(),
		},
	)
	if err != nil {
		return nil, fmt.Errorf("search service tokens: %w", err)
	}

	// Make res
	response := make([]*authservicev1.ServiceToken, len(results.Tokens))
	for i, token := range results.Tokens {
		response[i] = &authservicev1.ServiceToken{
			Id:          token.ID.String(),
			Name:        token.Name,
			Roles:       token.Roles,
			Description: token.Description,
			Created:     timestamppb.New(token.Created),
		}
	}

	return &authservicev1.SearchServiceTokensResponse{
		Tokens: response,
	}, nil
}

// DeleteServiceToken removes a service token by ID.
func (a *Adapter) DeleteServiceToken(
	ctx context.Context,
	req *authservicev1.DeleteServiceTokenRequest,
) (*emptypb.Empty, error) {
	// Create audit metadata
	auditmd := map[string]any{
		"id": req.GetId(),
	}

	// Parse id
	id, err := uuid.Parse(req.GetId())
	if err != nil {
		return nil, ErrInvalidID
	}

	// Delete service token
	if err := a.service.DeleteServiceToken(
		ctx,
		id,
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

		return nil, fmt.Errorf("delete service token: %w", err)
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
