// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package policies

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/google/uuid"
	auditclient "go.microcore.dev/audit-sdk/client"
	authcommonv1 "go.microcore.dev/auth-contract/gen/microcore/auth/common/v1"
	authservicev1 "go.microcore.dev/auth-contract/gen/microcore/auth/service/v1"
	"go.microcore.dev/auth-service/pkg/domain"
	"go.microcore.dev/auth-service/pkg/port/inbound/policies"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type (
	// AdapterConfig provides actions GRPC adapter handler configuration.
	AdapterConfig struct {
		Logger      *slog.Logger
		Service     policies.Policies
		AuditClient auditclient.Client
	}

	// Adapter handles actions gRPC requests.
	Adapter struct {
		authservicev1.UnimplementedPoliciesServiceServer
		logger      *slog.Logger
		service     policies.Policies
		auditClient auditclient.Client
	}
)

// NewAdapter creates a new instance of the adapter.
func NewAdapter(config *AdapterConfig) authservicev1.PoliciesServiceServer {
	return &Adapter{
		logger:      config.Logger,
		service:     config.Service,
		auditClient: config.AuditClient,
	}
}

// CreatePolicy creates a new policy from the request data.
func (a *Adapter) CreatePolicy(
	ctx context.Context,
	req *authservicev1.CreatePolicyRequest,
) (*authservicev1.CreatePolicyResponse, error) {
	access := domain.PolicyAccess(authcommonv1.PolicyAccess_name[int32(req.GetAccess())])
	requireMFA := domain.PolicyRequireMFA(authcommonv1.PolicyRequireMfa_name[int32(req.GetRequireMfa())])
	tokenType := domain.PolicyTokenType(authcommonv1.PolicyTokenType_name[int32(req.GetTokenType())])

	// Create audit metadata
	auditmd := map[string]any{
		"service":     req.GetService(),
		"namespace":   req.GetNamespace(),
		"resource":    req.GetResource(),
		"action":      req.GetAction(),
		"access":      string(access),
		"require_mfa": string(requireMFA),
		"token_type":  string(tokenType),
	}

	// Create policy
	policy, err := a.service.CreatePolicy(
		ctx,
		policies.CreatePolicyData{
			Service:    req.GetService(),
			Namespace:  req.GetNamespace(),
			Resource:   req.GetResource(),
			Action:     req.GetAction(),
			Access:     access,
			RequireMFA: requireMFA,
			TokenType:  tokenType,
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

		return nil, fmt.Errorf("create policy: %w", err)
	}

	a.auditClient.Log(
		ctx,
		&auditclient.WriteData{
			Operation: nil,
			Actor:     nil,
			Metadata:  auditmd,
			Status:    auditclient.StatusSuccess,
			Result: map[string]any{
				"id": policy.ID.String(),
			},
		},
	)

	return &authservicev1.CreatePolicyResponse{
		Policy: a.mapPolicy(policy),
	}, nil
}

// UpdatePolicy updates an policy by ID.
func (a *Adapter) UpdatePolicy(
	ctx context.Context,
	req *authservicev1.UpdatePolicyRequest,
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

	// Get data
	var data policies.UpdatePolicyData
	if reqdata := req.GetData(); reqdata != nil {
		data.Service = reqdata.Service
		data.Namespace = reqdata.Namespace
		data.Resource = reqdata.Resource

		data.Action = reqdata.Action
		if reqdata.Access != nil {
			data.Access = new(domain.PolicyAccess(authcommonv1.PolicyAccess_name[int32(reqdata.GetAccess())]))
		}

		if reqdata.RequireMfa != nil {
			data.RequireMFA = new(domain.PolicyRequireMFA(authcommonv1.PolicyRequireMfa_name[int32(reqdata.GetRequireMfa())]))
		}

		if reqdata.TokenType != nil {
			data.TokenType = new(domain.PolicyTokenType(authcommonv1.PolicyTokenType_name[int32(reqdata.GetTokenType())]))
		}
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

	if data.Access != nil {
		auditmd["new_sccess"] = string(*data.Access)
	}

	if data.RequireMFA != nil {
		auditmd["new_require_mfa"] = string(*data.RequireMFA)
	}

	if data.TokenType != nil {
		auditmd["new_token_type"] = string(*data.TokenType)
	}

	// Update policy
	if err := a.service.UpdatePolicy(
		ctx,
		id,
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

		return nil, fmt.Errorf("update policy: %w", err)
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

// SearchPolicies returns policies matching the provided filters.
func (a *Adapter) SearchPolicies(
	ctx context.Context,
	req *authservicev1.SearchPoliciesRequest,
) (*authservicev1.SearchPoliciesResponse, error) {
	// Parse id
	id := make([]uuid.UUID, len(req.GetId()))
	for i, s := range req.GetId() {
		v, err := uuid.Parse(s)
		if err != nil {
			return nil, ErrInvalidID
		}

		id[i] = v
	}

	// Get access
	access := req.GetAccess()

	policyAccess := make([]domain.PolicyAccess, len(access))
	for i := range access {
		policyAccess[i] = domain.PolicyAccess(authcommonv1.PolicyAccess_name[int32(access[i])])
	}

	// Get require mfa
	requireMfa := req.GetRequireMfa()

	policyRequireMfa := make([]domain.PolicyRequireMFA, len(requireMfa))
	for i := range requireMfa {
		policyRequireMfa[i] = domain.PolicyRequireMFA(authcommonv1.PolicyRequireMfa_name[int32(requireMfa[i])])
	}

	// Get token type
	tokenType := req.GetTokenType()

	policyTokenType := make([]domain.PolicyTokenType, len(tokenType))
	for i := range tokenType {
		policyTokenType[i] = domain.PolicyTokenType(authcommonv1.PolicyTokenType_name[int32(tokenType[i])])
	}

	const (
		paginationPage  = 1
		paginationLimit = 20
	)

	// Create pagination
	pagination := policies.SearchPoliciesPaginationData{
		Page:       paginationPage,
		Limit:      paginationLimit,
		SortBy:     "created",
		Descending: true,
	}
	if reqpag := req.GetPagination(); reqpag != nil {
		pagination.Page = reqpag.GetPage()
		pagination.Limit = reqpag.GetLimit()
		pagination.SortBy = reqpag.GetSortBy()
		pagination.Descending = reqpag.GetDescending()
	}

	// Search policies
	results, err := a.service.SearchPolicies(
		ctx,
		policies.SearchPoliciesData{
			Filter: policies.SearchPoliciesFilterData{
				ID:         id,
				Service:    req.GetService(),
				Namespace:  req.GetNamespace(),
				Resource:   req.GetResource(),
				Action:     req.GetAction(),
				Access:     policyAccess,
				RequireMFA: policyRequireMfa,
				TokenType:  policyTokenType,
			},
			Pagination: pagination,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("search policies: %w", err)
	}

	// Make res
	items := make([]*authservicev1.Policy, len(results.Items))
	for i, policy := range results.Items {
		items[i] = a.mapPolicy(&policy)
	}

	return &authservicev1.SearchPoliciesResponse{
		Items: items,
		Pagination: &authservicev1.SearchPoliciesResponse_Pagination{
			Page:       results.Page,
			Limit:      results.Limit,
			SortBy:     results.SortBy,
			Descending: results.Descending,
			Total:      results.Total,
		},
	}, nil
}

// DeletePolicy deletes an policy by ID.
func (a *Adapter) DeletePolicy(
	ctx context.Context,
	req *authservicev1.DeletePolicyRequest,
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

	// Delete policy
	if err := a.service.DeletePolicy(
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

		return nil, fmt.Errorf("delete policy: %w", err)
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

func (a *Adapter) mapPolicy(
	policy *domain.Policy,
) *authservicev1.Policy {
	return &authservicev1.Policy{
		Id:         policy.ID.String(),
		Service:    policy.Service,
		Namespace:  policy.Namespace,
		Resource:   policy.Resource,
		Action:     policy.Action,
		Access:     authcommonv1.PolicyAccess(authcommonv1.PolicyAccess_value[string(policy.Access)]),
		RequireMfa: authcommonv1.PolicyRequireMfa(authcommonv1.PolicyRequireMfa_value[string(policy.RequireMFA)]),
		TokenType:  authcommonv1.PolicyTokenType(authcommonv1.PolicyTokenType_value[string(policy.TokenType)]),
		Updated:    timestamppb.New(policy.Updated),
		Created:    timestamppb.New(policy.Created),
	}
}
