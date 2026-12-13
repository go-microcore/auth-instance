//go:build wireinject

// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package seed

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/google/wire"
	policiesprojectionoa "go.microcore.dev/auth-service/pkg/adapter/outbound/policies/projection"
	policiesrepositoryoa "go.microcore.dev/auth-service/pkg/adapter/outbound/policies/repository/postgres"
	policiessyncoa "go.microcore.dev/auth-service/pkg/adapter/outbound/policies/sync/redis"
	rolesprojectionoa "go.microcore.dev/auth-service/pkg/adapter/outbound/roles/projection"
	rolesrepositoryoa "go.microcore.dev/auth-service/pkg/adapter/outbound/roles/repository/postgres"
	rolessyncoa "go.microcore.dev/auth-service/pkg/adapter/outbound/roles/sync/redis"
	tokensoa "go.microcore.dev/auth-service/pkg/adapter/outbound/tokens"
	tokenscachedistributedoa "go.microcore.dev/auth-service/pkg/adapter/outbound/tokens/cache/distributed/redis"
	tokenscachelocaloa "go.microcore.dev/auth-service/pkg/adapter/outbound/tokens/cache/local/lru"
	tokensrepositoryoa "go.microcore.dev/auth-service/pkg/adapter/outbound/tokens/repository/postgres"
	tokensvalidatorjwtoa "go.microcore.dev/auth-service/pkg/adapter/outbound/tokens/validator/jwt"
	policiesip "go.microcore.dev/auth-service/pkg/port/inbound/policies"
	rolesip "go.microcore.dev/auth-service/pkg/port/inbound/roles"
	tokensip "go.microcore.dev/auth-service/pkg/port/inbound/tokens"
	policiesprojectionop "go.microcore.dev/auth-service/pkg/port/outbound/policies/projection"
	policiesrepositoryop "go.microcore.dev/auth-service/pkg/port/outbound/policies/repository"
	policiessyncop "go.microcore.dev/auth-service/pkg/port/outbound/policies/sync"
	rolesprojectionop "go.microcore.dev/auth-service/pkg/port/outbound/roles/projection"
	rolesrepositoryop "go.microcore.dev/auth-service/pkg/port/outbound/roles/repository"
	rolessyncop "go.microcore.dev/auth-service/pkg/port/outbound/roles/sync"
	tokensop "go.microcore.dev/auth-service/pkg/port/outbound/tokens"
	tokenscachedistributedop "go.microcore.dev/auth-service/pkg/port/outbound/tokens/cache/distributed"
	tokenscachelocalop "go.microcore.dev/auth-service/pkg/port/outbound/tokens/cache/local"
	tokensrepositoryop "go.microcore.dev/auth-service/pkg/port/outbound/tokens/repository"
	tokensvalidatorop "go.microcore.dev/auth-service/pkg/port/outbound/tokens/validator"
	policiess "go.microcore.dev/auth-service/pkg/services/policies"
	roless "go.microcore.dev/auth-service/pkg/services/roles"
	tokenss "go.microcore.dev/auth-service/pkg/services/tokens"
	"go.microcore.dev/runtime/db/postgres"
	postgresclient "go.microcore.dev/runtime/db/postgres/client"
	"go.microcore.dev/runtime/db/redis"
	redisclient "go.microcore.dev/runtime/db/redis/client"
	"go.microcore.dev/runtime/log"
	"go.microcore.dev/runtime/telemetry"
)

func Init(ctx context.Context, opts *Options) (*Seed, error) {
	wire.Build(
		NewConfig,
		newLogger,
		newTelemetryManager,
		newPostgresManager,
		newRedisManager,
		// Outbound adapter
		newTokensRepositoryOutboundAdapter,
		newTokensCacheLocalOutboundAdapter,
		newTokensCacheDistributedOutboundAdapter,
		newTokensValidatorOutboundAdapter,
		newTokensOutboundAdapter,
		newRolesRepositoryOutboundAdapter,
		newRolesProjectionOutboundAdapter,
		newRolesSyncOutboundAdapter,
		newPoliciesRepositoryOutboundAdapter,
		newPoliciesProjectionOutboundAdapter,
		newPoliciesSyncOutboundAdapter,
		// Service
		newTokensService,
		newRolesService,
		newPoliciesService,

		newSeed,
	)
	return nil, nil
}

func newLogger(
	cfg *Config,
) *slog.Logger {
	return log.New(cfg.Service.Name)
}

func newTelemetryManager(
	ctx context.Context,
	cfg *Config,
) (telemetry.Manager, error) {
	if cfg.Telemetry.Enabled {
		manager, err := telemetry.NewDefaultInsecureOtlpGrpc(
			ctx,
			cfg.Telemetry.Server,
			cfg.Service.Name,
		)
		if err != nil {
			return nil, fmt.Errorf("init telemetry manager: %w", err)
		}
		return manager, nil
	}
	return nil, nil
}

func newPostgresManager(
	cfg *Config,
	telemetryManager telemetry.Manager,
) (postgres.Manager, error) {
	manager, err := postgres.New(
		postgres.WithClientOptions(
			postgresclient.WithPostgresDSN(
				fmt.Sprintf("host=%s port=%s user=%s password=%s dbname=%s sslmode=%s",
					cfg.Postgres.Host,
					cfg.Postgres.Port,
					cfg.Postgres.User,
					cfg.Postgres.Password,
					cfg.Postgres.DB,
					cfg.Postgres.SSL,
				),
			),
		),
	)
	if err != nil {
		return nil, fmt.Errorf("init postgres manager: %w", err)
	}
	if cfg.Telemetry.Enabled {
		if err := manager.SetTelemetryManager(telemetryManager); err != nil {
			return nil, fmt.Errorf("init postgres manager: set telemetry manager: %w", err)
		}
	}
	return manager, nil
}

func newRedisManager(
	cfg *Config,
	telemetryManager telemetry.Manager,
) (redis.Manager, error) {
	manager := redis.New(
		redis.WithClientOptions(
			redisclient.WithAddr(cfg.Redis.Addr),
			redisclient.WithPassword(cfg.Redis.Password),
			redisclient.WithDB(cfg.Redis.DB),
		),
	)
	if cfg.Telemetry.Enabled {
		if err := manager.SetTelemetryManager(telemetryManager); err != nil {
			return nil, fmt.Errorf("init redis manager: set telemetry manager: %w", err)
		}
	}
	return manager, nil
}

// Outbound adapter

func newTokensRepositoryOutboundAdapter(
	postgresManager postgres.Manager,
) (tokensrepositoryop.Repository, error) {
	adapter, err := tokensrepositoryoa.Init(
		&tokensrepositoryoa.Options{
			PostgresManager: postgresManager,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("init tokens repository outbound adapter: %w", err)
	}
	return adapter, nil
}

func newTokensCacheLocalOutboundAdapter(
	redisManager redis.Manager,
) (tokenscachelocalop.Local, error) {
	adapter, err := tokenscachelocaloa.Init(
		&tokenscachelocaloa.Options{},
	)
	if err != nil {
		return nil, fmt.Errorf("init tokens local cache outbound adapter: %w", err)
	}
	return adapter, nil
}

func newTokensCacheDistributedOutboundAdapter(
	redisManager redis.Manager,
) (tokenscachedistributedop.Distributed, error) {
	adapter, err := tokenscachedistributedoa.Init(
		&tokenscachedistributedoa.Options{
			RedisManager: redisManager,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("init tokens distributed cache outbound adapter: %w", err)
	}
	return adapter, nil
}

func newTokensValidatorOutboundAdapter(
	localCache tokenscachelocalop.Local,
	distrCache tokenscachedistributedop.Distributed,
	projection tokensrepositoryop.Repository,
) (tokensvalidatorop.Validator, error) {
	adapter, err := tokensvalidatorjwtoa.Init(
		&tokensvalidatorjwtoa.Options{
			LocalCache: localCache,
			DistrCache: distrCache,
			Projection: projection,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("init tokens validator outbound adapter: %w", err)
	}
	return adapter, nil
}

func newTokensOutboundAdapter(
	validator tokensvalidatorop.Validator,
) (tokensop.Tokens, error) {
	adapter, err := tokensoa.Init(
		&tokensoa.Options{
			Validator: validator,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("init tokens outbound adapter: %w", err)
	}
	return adapter, nil
}

func newRolesRepositoryOutboundAdapter(
	postgresManager postgres.Manager,
) (rolesrepositoryop.Repository, error) {
	adapter, err := rolesrepositoryoa.Init(
		&rolesrepositoryoa.Options{
			PostgresManager: postgresManager,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("init roles repository outbound adapter: %w", err)
	}
	return adapter, nil
}

func newRolesProjectionOutboundAdapter(
	repository rolesrepositoryop.Repository,
) (rolesprojectionop.Projection, error) {
	adapter, err := rolesprojectionoa.Init(
		&rolesprojectionoa.Options{
			Repository: repository,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("init roles projection outbound adapter: %w", err)
	}
	return adapter, nil
}

func newRolesSyncOutboundAdapter(
	redisManager redis.Manager,
) (rolessyncop.Sync, error) {
	adapter, err := rolessyncoa.Init(
		&rolessyncoa.Options{
			RedisManager: redisManager,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("init roles sync outbound adapter: %w", err)
	}
	return adapter, nil
}

func newPoliciesRepositoryOutboundAdapter(
	postgresManager postgres.Manager,
) (policiesrepositoryop.Repository, error) {
	adapter, err := policiesrepositoryoa.Init(
		&policiesrepositoryoa.Options{
			PostgresManager: postgresManager,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("init policies repository outbound adapter: %w", err)
	}
	return adapter, nil
}

func newPoliciesProjectionOutboundAdapter(
	repository policiesrepositoryop.Repository,
) (policiesprojectionop.Projection, error) {
	adapter, err := policiesprojectionoa.Init(
		&policiesprojectionoa.Options{
			Repository: repository,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("init policies projection outbound adapter: %w", err)
	}
	return adapter, nil
}

func newPoliciesSyncOutboundAdapter(
	redisManager redis.Manager,
) (policiessyncop.Sync, error) {
	adapter, err := policiessyncoa.Init(
		&policiessyncoa.Options{
			RedisManager: redisManager,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("init policies sync outbound adapter: %w", err)
	}
	return adapter, nil
}

// Service

func newTokensService(
	tokens tokensop.Tokens,
	repository tokensrepositoryop.Repository,
) (tokensip.Tokens, error) {
	service, err := tokenss.Init(
		&tokenss.Options{
			Tokens:     tokens,
			Repository: repository,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("init service tokens service: %w", err)
	}
	return service, nil
}

func newRolesService(
	repository rolesrepositoryop.Repository,
	projection rolesprojectionop.Projection,
	sync rolessyncop.Sync,
) (rolesip.Roles, error) {
	service, err := roless.Init(
		&roless.Options{
			Repository: repository,
			Projection: projection,
			Sync:       sync,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("init roles service: %w", err)
	}
	return service, nil
}

func newPoliciesService(
	repository policiesrepositoryop.Repository,
	projection policiesprojectionop.Projection,
	sync policiessyncop.Sync,
) (policiesip.Policies, error) {
	service, err := policiess.Init(
		&policiess.Options{
			Repository:       repository,
			Projection:       projection,
			Sync:             sync,
			MessagingManager: nil,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("init policies service: %w", err)
	}
	return service, nil
}

func newSeed(
	options *Options,
	config *Config,
	logger *slog.Logger,
	tokensService tokensip.Tokens,
	rolesService rolesip.Roles,
	policiesService policiesip.Policies,
) *Seed {
	return &Seed{
		Options: options,
		Config:  config,
		Logger:  logger,
		Service: &Service{
			Tokens:   tokensService,
			Roles:    rolesService,
			Policies: policiesService,
		},
	}
}
