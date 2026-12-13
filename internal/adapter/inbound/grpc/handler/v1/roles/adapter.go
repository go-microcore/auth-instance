// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package roles

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	auditclient "go.microcore.dev/audit-sdk/client"
	authservicev1 "go.microcore.dev/auth-contract/gen/microcore/auth/service/v1"
	authcontext "go.microcore.dev/auth-sdk/context"
	"go.microcore.dev/auth-service/pkg/port/inbound/roles"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type (
	// AdapterConfig provides tokens GRPC adapter handler configuration.
	AdapterConfig struct {
		Logger      *slog.Logger
		Service     roles.Roles
		AuditClient auditclient.Client
	}

	// Adapter handles role gRPC requests.
	Adapter struct {
		authservicev1.UnimplementedRolesServiceServer
		logger      *slog.Logger
		service     roles.Roles
		auditClient auditclient.Client
	}
)

// NewAdapter creates a new instance of the adapter.
func NewAdapter(config *AdapterConfig) authservicev1.RolesServiceServer {
	return &Adapter{
		logger:      config.Logger,
		service:     config.Service,
		auditClient: config.AuditClient,
	}
}

// Roles

// CreateRole creates a role from the gRPC request.
func (a *Adapter) CreateRole(
	ctx context.Context,
	req *authservicev1.CreateRoleRequest,
) (*authservicev1.CreateRoleResponse, error) {
	// Create audit metadata
	auditmd := map[string]any{
		"id":          req.GetId(),
		"name":        req.GetName(),
		"description": req.GetDescription(),
		"is_system":   req.GetIsSystem(),
		"is_service":  req.GetIsService(),
	}

	// Create role
	res, err := a.service.CreateRole(
		ctx,
		roles.CreateRoleData{
			ID:          req.GetId(),
			Name:        req.GetName(),
			Description: req.GetDescription(),
			IsSystem:    req.GetIsSystem(),
			IsService:   req.GetIsService(),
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

		return nil, fmt.Errorf("create role: %w", err)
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

	return &authservicev1.CreateRoleResponse{
		Role: &authservicev1.Role{
			Id:          res.ID,
			Name:        res.Name,
			Description: res.Description,
			IsSystem:    res.IsSystem,
			IsService:   res.IsService,
			Updated:     timestamppb.New(res.Updated),
			Created:     timestamppb.New(res.Created),
		},
	}, nil
}

// SearchRoles queries roles by the provided filters.
func (a *Adapter) SearchRoles(
	ctx context.Context,
	req *authservicev1.SearchRolesRequest,
) (*authservicev1.SearchRolesResponse, error) {
	// Search roles
	results, err := a.service.SearchRoles(
		ctx,
		roles.SearchRolesData{
			ID:        req.GetId(),
			Name:      req.GetName(),
			IsSystem:  req.IsSystem,
			IsService: req.IsService,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("search roles: %w", err)
	}

	// Make res
	response := make([]*authservicev1.Role, len(results.Roles))
	for i, role := range results.Roles {
		rules := make([]*authservicev1.Rule, len(role.Rules))
		for j, rule := range role.Rules {
			rules[j] = &authservicev1.Rule{
				Id:        rule.ID,
				RoleId:    rule.RoleID,
				Service:   rule.Service,
				Namespace: rule.Namespace,
				Resource:  rule.Resource,
				Action:    rule.Action,
				Updated:   timestamppb.New(rule.Updated),
				Created:   timestamppb.New(rule.Created),
			}
		}

		response[i] = &authservicev1.Role{
			Id:          role.ID,
			Name:        role.Name,
			Description: role.Description,
			IsSystem:    role.IsSystem,
			IsService:   role.IsService,
			Updated:     timestamppb.New(role.Updated),
			Created:     timestamppb.New(role.Created),
			Rules:       rules,
		}
	}

	return &authservicev1.SearchRolesResponse{
		Roles: response,
	}, nil
}

// UpdateRole updates a role from the gRPC request.
func (a *Adapter) UpdateRole(
	ctx context.Context,
	req *authservicev1.UpdateRoleRequest,
) (*emptypb.Empty, error) {
	// Create audit metadata
	auditmd := map[string]any{
		"id": req.GetId(),
	}

	var data roles.UpdateRoleData

	if req.GetData() != nil {
		data.ID = req.GetData().Id
		data.Name = req.GetData().Name
		data.Description = req.GetData().Description
		data.IsSystem = req.GetData().IsSystem
		data.IsService = req.GetData().IsService
	}

	if data.ID != nil {
		auditmd["new_id"] = *data.ID
	}

	if data.Name != nil {
		auditmd["new_name"] = *data.Name
	}

	if data.Description != nil {
		auditmd["new_description"] = *data.Description
	}

	if data.IsSystem != nil {
		auditmd["new_is_system"] = *data.IsSystem
	}

	if data.IsService != nil {
		auditmd["new_is_service"] = *data.IsService
	}

	// Update role
	if err := a.service.UpdateRole(
		ctx,
		req.GetId(),
		data,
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

		return nil, fmt.Errorf("update role: %w", err)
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

// DeleteRole removes a role by ID.
func (a *Adapter) DeleteRole(
	ctx context.Context,
	req *authservicev1.DeleteRoleRequest,
) (*emptypb.Empty, error) {
	// Create audit metadata
	auditmd := map[string]any{
		"id": req.GetId(),
	}

	// Delete role
	if err := a.service.DeleteRole(
		ctx,
		req.GetId(),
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

		return nil, fmt.Errorf("delete role: %w", err)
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

// AuthorizeRole checks whether the caller can use the requested action.
func (a *Adapter) AuthorizeRole(
	ctx context.Context,
	req *authservicev1.AuthorizeRoleRequest,
) (*authservicev1.AuthorizeRoleResponse, error) {
	// Get auth ctx
	authCtx, ok := authcontext.GetContext(ctx)
	if !ok {
		return nil, errors.New("get auth context")
	}

	// Authorize roles
	if err := a.service.AuthorizeRoles(
		ctx,
		roles.AuthorizeRolesData{
			Roles:     authCtx.Roles,
			Service:   req.GetService(),
			Namespace: req.GetNamespace(),
			Resource:  req.GetResource(),
			Action:    req.GetAction(),
		},
	); err != nil {
		return nil, fmt.Errorf("authorize roles: %w", err)
	}

	var expires *timestamppb.Timestamp
	if authCtx.Expires != nil {
		expires = timestamppb.New(*authCtx.Expires)
	}

	return &authservicev1.AuthorizeRoleResponse{
		Token: &authservicev1.Token{
			Id:          authCtx.ID.String(),
			Type:        authservicev1.TokenType(authservicev1.TokenType_value[string(authCtx.TokenType)]),
			AccountId:   authCtx.AccountID,
			ServiceId:   authCtx.ServiceID,
			Device:      authCtx.Device,
			Roles:       authCtx.Roles,
			MfaRequired: authCtx.MFARequired,
			Expires:     expires,
			Issued:      timestamppb.New(authCtx.Issued),
			Issuer:      authCtx.Issuer,
			Audience:    authCtx.Audience,
		},
	}, nil
}

// Rules

// CreateRule creates a role rule from the gRPC request.
func (a *Adapter) CreateRule(
	ctx context.Context,
	req *authservicev1.CreateRuleRequest,
) (*authservicev1.CreateRuleResponse, error) {
	// Create audit metadata
	auditmd := map[string]any{
		"role_id":   req.GetRoleId(),
		"service":   req.GetService(),
		"namespace": req.GetNamespace(),
		"resource":  req.GetResource(),
		"action":    req.GetAction(),
	}

	// Create rule
	res, err := a.service.CreateRule(
		ctx,
		roles.CreateRuleData{
			RoleID:    req.GetRoleId(),
			Service:   req.GetService(),
			Namespace: req.GetNamespace(),
			Resource:  req.GetResource(),
			Action:    req.GetAction(),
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

		return nil, fmt.Errorf("create rule: %w", err)
	}

	a.auditClient.Log(
		ctx,
		&auditclient.WriteData{
			Operation: nil,
			Actor:     nil,
			Metadata:  auditmd,
			Status:    auditclient.StatusSuccess,
			Result: map[string]any{
				"id": res.ID,
			},
		},
	)

	return &authservicev1.CreateRuleResponse{
		Rule: &authservicev1.Rule{
			Id:        res.ID,
			RoleId:    res.RoleID,
			Service:   res.Service,
			Namespace: res.Namespace,
			Resource:  res.Resource,
			Action:    res.Action,
			Updated:   timestamppb.New(res.Updated),
			Created:   timestamppb.New(res.Created),
		},
	}, nil
}

// SearchRules queries rules by the provided filters.
func (a *Adapter) SearchRules(
	ctx context.Context,
	req *authservicev1.SearchRulesRequest,
) (*authservicev1.SearchRulesResponse, error) {
	results, err := a.service.SearchRules(
		ctx,
		roles.SearchRulesData{
			ID:        req.GetId(),
			RoleID:    req.GetRoleId(),
			Service:   req.GetService(),
			Namespace: req.GetNamespace(),
			Resource:  req.GetResource(),
			Action:    req.GetAction(),
		},
	)
	if err != nil {
		return nil, fmt.Errorf("search http rules: %w", err)
	}

	// Make res
	response := make([]*authservicev1.Rule, len(results.Rules))
	for i, rule := range results.Rules {
		response[i] = &authservicev1.Rule{
			Id:        rule.ID,
			RoleId:    rule.RoleID,
			Service:   rule.Service,
			Namespace: rule.Namespace,
			Resource:  rule.Resource,
			Action:    rule.Action,
			Updated:   timestamppb.New(rule.Updated),
			Created:   timestamppb.New(rule.Created),
		}
	}

	return &authservicev1.SearchRulesResponse{
		Rules: response,
	}, nil
}

// UpdateRule updates a rule from the gRPC request.
func (a *Adapter) UpdateRule(
	ctx context.Context,
	req *authservicev1.UpdateRuleRequest,
) (*emptypb.Empty, error) {
	// Create audit metadata
	auditmd := map[string]any{
		"id": req.GetId(),
	}

	var data roles.UpdateRuleData

	if req.GetData() != nil {
		data.RoleID = req.GetData().RoleId
		data.Service = req.GetData().Service
		data.Namespace = req.GetData().Namespace
		data.Resource = req.GetData().Resource
		data.Action = req.GetData().Action
	}

	if data.RoleID != nil {
		auditmd["new_role_id"] = *data.RoleID
	}

	if data.Service != nil {
		auditmd["new_service"] = *data.Service
	}

	if data.Namespace != nil {
		auditmd["new_namespace"] = *data.Namespace
	}

	if data.Resource != nil {
		auditmd["new_resource"] = *data.Resource
	}

	if data.Action != nil {
		auditmd["new_action"] = *data.Action
	}

	// Update rule
	if err := a.service.UpdateRule(
		ctx,
		req.GetId(),
		data,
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

		return nil, fmt.Errorf("update rule: %w", err)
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

// DeleteRule removes a rule by ID.
func (a *Adapter) DeleteRule(
	ctx context.Context,
	req *authservicev1.DeleteRuleRequest,
) (*emptypb.Empty, error) {
	// Create audit metadata
	auditmd := map[string]any{
		"id": req.GetId(),
	}

	// Delete rule
	if err := a.service.DeleteRule(
		ctx,
		req.GetId(),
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

		return nil, fmt.Errorf("delete rule: %w", err)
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
