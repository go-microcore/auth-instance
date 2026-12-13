//go:build wireinject

// Copyright (c) 2026 Microcore (https://microcore.dev)
// Licensed under the MIT License. See LICENSE file for details.

package server

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/IBM/sarama"
	"github.com/ThreeDotsLabs/watermill-kafka/v3/pkg/kafka"
	"github.com/ThreeDotsLabs/watermill-nats/v2/pkg/nats"
	"github.com/ThreeDotsLabs/watermill/message"
	"github.com/google/uuid"
	"github.com/google/wire"
	natsgo "github.com/nats-io/nats.go"
	auditclient "go.microcore.dev/audit-sdk/client"
	authservicev1 "go.microcore.dev/auth-contract/gen/microcore/auth/service/v1"
	authorizerpolicies "go.microcore.dev/auth-instance/internal/adapter/inbound/grpc/authorizer/policies"
	authorizerroles "go.microcore.dev/auth-instance/internal/adapter/inbound/grpc/authorizer/roles"
	policiesgrpcv1 "go.microcore.dev/auth-instance/internal/adapter/inbound/grpc/handler/v1/policies"
	rolesgrpcv1 "go.microcore.dev/auth-instance/internal/adapter/inbound/grpc/handler/v1/roles"
	sessionsgrpcv1 "go.microcore.dev/auth-instance/internal/adapter/inbound/grpc/handler/v1/sessions"
	tokensgrpcv1 "go.microcore.dev/auth-instance/internal/adapter/inbound/grpc/handler/v1/tokens"
	policiesmessv1a "go.microcore.dev/auth-instance/internal/adapter/inbound/messaging/handler/v1/policies"
	rolesmessv1a "go.microcore.dev/auth-instance/internal/adapter/inbound/messaging/handler/v1/roles"
	tokensmessv1a "go.microcore.dev/auth-instance/internal/adapter/inbound/messaging/handler/v1/tokens"
	authauthorizer "go.microcore.dev/auth-sdk/authorizer"
	authpolicies "go.microcore.dev/auth-sdk/authorizer/policies"
	authroles "go.microcore.dev/auth-sdk/authorizer/roles"
	authinterceptor "go.microcore.dev/auth-sdk/grpc/interceptor"
	policiesprojectionoa "go.microcore.dev/auth-service/pkg/adapter/outbound/policies/projection"
	policiesreconcileroa "go.microcore.dev/auth-service/pkg/adapter/outbound/policies/reconciler"
	policiesrepositoryoa "go.microcore.dev/auth-service/pkg/adapter/outbound/policies/repository/postgres"
	policiessyncoa "go.microcore.dev/auth-service/pkg/adapter/outbound/policies/sync/redis"
	rolesprojectionoa "go.microcore.dev/auth-service/pkg/adapter/outbound/roles/projection"
	rolesreconcileroa "go.microcore.dev/auth-service/pkg/adapter/outbound/roles/reconciler"
	rolesrepositoryoa "go.microcore.dev/auth-service/pkg/adapter/outbound/roles/repository/postgres"
	rolessyncoa "go.microcore.dev/auth-service/pkg/adapter/outbound/roles/sync/redis"
	sessionsrepositoryoa "go.microcore.dev/auth-service/pkg/adapter/outbound/sessions/repository/redis"
	tokensoa "go.microcore.dev/auth-service/pkg/adapter/outbound/tokens"
	tokenscachedistributedoa "go.microcore.dev/auth-service/pkg/adapter/outbound/tokens/cache/distributed/redis"
	tokenscachelocaloa "go.microcore.dev/auth-service/pkg/adapter/outbound/tokens/cache/local/lru"
	tokensrepositoryoa "go.microcore.dev/auth-service/pkg/adapter/outbound/tokens/repository/postgres"
	tokensvalidatorjwtoa "go.microcore.dev/auth-service/pkg/adapter/outbound/tokens/validator/jwt"
	policiesip "go.microcore.dev/auth-service/pkg/port/inbound/policies"
	rolesip "go.microcore.dev/auth-service/pkg/port/inbound/roles"
	sessionsip "go.microcore.dev/auth-service/pkg/port/inbound/sessions"
	tokensip "go.microcore.dev/auth-service/pkg/port/inbound/tokens"
	policiesprojectionop "go.microcore.dev/auth-service/pkg/port/outbound/policies/projection"
	policiesreconcilerop "go.microcore.dev/auth-service/pkg/port/outbound/policies/reconciler"
	policiesrepositoryop "go.microcore.dev/auth-service/pkg/port/outbound/policies/repository"
	policiessyncop "go.microcore.dev/auth-service/pkg/port/outbound/policies/sync"
	rolesprojectionop "go.microcore.dev/auth-service/pkg/port/outbound/roles/projection"
	rolesreconcilerop "go.microcore.dev/auth-service/pkg/port/outbound/roles/reconciler"
	rolesrepositoryop "go.microcore.dev/auth-service/pkg/port/outbound/roles/repository"
	rolessyncop "go.microcore.dev/auth-service/pkg/port/outbound/roles/sync"
	sessionsrepositoryop "go.microcore.dev/auth-service/pkg/port/outbound/sessions/repository"
	tokensop "go.microcore.dev/auth-service/pkg/port/outbound/tokens"
	tokenscachedistributedop "go.microcore.dev/auth-service/pkg/port/outbound/tokens/cache/distributed"
	tokenscachelocalop "go.microcore.dev/auth-service/pkg/port/outbound/tokens/cache/local"
	tokensrepositoryop "go.microcore.dev/auth-service/pkg/port/outbound/tokens/repository"
	tokensvalidatorop "go.microcore.dev/auth-service/pkg/port/outbound/tokens/validator"
	policiess "go.microcore.dev/auth-service/pkg/services/policies"
	roless "go.microcore.dev/auth-service/pkg/services/roles"
	sessionss "go.microcore.dev/auth-service/pkg/services/sessions"
	tokenss "go.microcore.dev/auth-service/pkg/services/tokens"
	controllerclientworker "go.microcore.dev/controller-sdk/client/worker"
	controllergrpcinterceptor "go.microcore.dev/controller-sdk/grpc/interceptor"
	controllergrpcinterceptormethods "go.microcore.dev/controller-sdk/grpc/interceptor/methods"
	"go.microcore.dev/runtime/db/postgres"
	postgresclient "go.microcore.dev/runtime/db/postgres/client"
	"go.microcore.dev/runtime/db/redis"
	redisclient "go.microcore.dev/runtime/db/redis/client"
	"go.microcore.dev/runtime/log"
	"go.microcore.dev/runtime/messaging"
	kafkapub "go.microcore.dev/runtime/messaging/publisher/kafka"
	natspub "go.microcore.dev/runtime/messaging/publisher/nats"
	redispub "go.microcore.dev/runtime/messaging/publisher/redis"
	kafkasub "go.microcore.dev/runtime/messaging/subscriber/kafka"
	natssub "go.microcore.dev/runtime/messaging/subscriber/nats"
	redissub "go.microcore.dev/runtime/messaging/subscriber/redis"
	"go.microcore.dev/runtime/telemetry"
	grpcclient "go.microcore.dev/runtime/transport/grpc/client"
	grpcclientcore "go.microcore.dev/runtime/transport/grpc/client/core"
	grpcserver "go.microcore.dev/runtime/transport/grpc/server"
	grpcservercore "go.microcore.dev/runtime/transport/grpc/server/core"
	grpcserverlistener "go.microcore.dev/runtime/transport/grpc/server/listener"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/protobuf/reflect/protoreflect"
)

type (
	messmanager struct {
		service    messaging.Manager
		controller messaging.Manager
	}
)

func Init(ctx context.Context, opts *Options) (*Server, error) {
	wire.Build(
		NewConfig,
		newLogger,
		newTelemetryManager,
		newPostgresManager,
		newRedisManager,
		newMessagingManager,
		newGRPCServerManager,
		newGRPCHealthServer,
		// Audit
		newAuditClient,
		// Controller
		newControllerClientWorker,
		newControllerInterceptorMethods,
		// Auth
		newAuthAuthorizerRoles,
		newAuthAuthorizerPolicies,
		newAuthAuthorizer,
		// Outbound adapter
		newRolesRepositoryOutboundAdapter,
		newRolesProjectionOutboundAdapter,
		newRolesReconcilerOutboundAdapter,
		newRolesSyncOutboundAdapter,
		newTokensRepositoryOutboundAdapter,
		newTokensCacheLocalOutboundAdapter,
		newTokensCacheDistributedOutboundAdapter,
		newTokensValidatorOutboundAdapter,
		newTokensOutboundAdapter,
		newSessionsRepositoryOutboundAdapter,
		newPoliciesRepositoryOutboundAdapter,
		newPoliciesProjectionOutboundAdapter,
		newPoliciesReconcilerOutboundAdapter,
		newPoliciesSyncOutboundAdapter,
		// Service
		newRolesService,
		newTokensService,
		newSessionsService,
		newPoliciesService,
		// GRPC handler
		newRolesGRPCHandler,
		newTokensGRPCHandler,
		newSessionsGRPCHandler,
		newPoliciesGRPCHandler,
		// Messaging handlers
		newRolesMessagingHandler,
		newTokensMessagingHandler,
		newPoliciesMessagingHandler,
		// GRPC interceptor
		newAuthGRPCInterceptor,
		newControllerGRPCInterceptor,

		newServer,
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

func newMessagingManager(
	ctx context.Context,
	opts *Options,
	cfg *Config,
	telemetryManager telemetry.Manager,
) (*messmanager, error) {
	var (
		servicesubscriber    message.Subscriber
		controllersubscriber message.Subscriber
		servicepublisher     message.Publisher
		controllerpublisher  message.Publisher
		err                  error
	)

	switch cfg.Messaging.Transport {
	case "_kafka":
		servicesubscriber, err = kafkasub.New(
			opts.Name,
			kafkasub.WithBrokers(cfg.Kafka.Brokers),
		)
		if err != nil {
			return nil, fmt.Errorf("init messaging kafka service subscriber: %w", err)
		}

		saramaSubscriberConfig := kafka.DefaultSaramaSubscriberConfig()
		saramaSubscriberConfig.Consumer.Offsets.Initial = sarama.OffsetNewest
		saramaSubscriberConfig.Consumer.Offsets.AutoCommit.Enable = false

		controllersubscriber, err = kafkasub.New(
			uuid.NewString(),
			kafkasub.WithBrokers(cfg.Kafka.Brokers),
			kafkasub.WithSaramaConfig(saramaSubscriberConfig),
		)
		if err != nil {
			return nil, fmt.Errorf("init messaging kafka controller subscriber: %w", err)
		}

		servicepublisher, err = kafkapub.New(
			kafkapub.WithBrokers(cfg.Kafka.Brokers),
		)
		if err != nil {
			return nil, fmt.Errorf("init messaging kafka service publisher: %w", err)
		}

		controllerpublisher, err = kafkapub.New(
			kafkapub.WithBrokers(cfg.Kafka.Brokers),
		)
		if err != nil {
			return nil, fmt.Errorf("init messaging kafka controller publisher: %w", err)
		}
	case "_nats":
		servicesubscriber, err = natssub.New(
			opts.Name,
			natssub.WithURL(cfg.Nats.URL),
		)
		if err != nil {
			return nil, fmt.Errorf("init messaging nats service subscriber: %w", err)
		}

		controllergroup := uuid.NewString()
		controllersubscriber, err = natssub.New(
			controllergroup,
			natssub.WithURL(cfg.Nats.URL),
			natssub.WithJetStream(
				nats.JetStreamConfig{
					Disabled:      false,
					AutoProvision: true,
					SubscribeOptions: []natsgo.SubOpt{
						natsgo.AckExplicit(),
						natsgo.DeliverNew(),
						natsgo.InactiveThreshold(1 * time.Minute),
					},
					AckAsync:      false,
					DurablePrefix: controllergroup,
				},
			),
		)
		if err != nil {
			return nil, fmt.Errorf("init messaging nats controller subscriber: %w", err)
		}

		servicepublisher, err = natspub.New(
			natspub.WithURL(cfg.Nats.URL),
		)
		if err != nil {
			return nil, fmt.Errorf("init messaging nats service publisher: %w", err)
		}

		controllerpublisher, err = natspub.New(
			natspub.WithURL(cfg.Nats.URL),
		)
		if err != nil {
			return nil, fmt.Errorf("init messaging nats controller publisher: %w", err)
		}
	case "redis":
		serviceSubscriberManager := redis.New(
			redis.WithClientOptions(
				redisclient.WithAddr(cfg.Redis.Addr),
				redisclient.WithPassword(cfg.Redis.Password),
				redisclient.WithDB(cfg.Redis.DB),
			),
			redis.WithoutShutdownHandler(),
		)

		controllerSubscriberManager := redis.New(
			redis.WithClientOptions(
				redisclient.WithAddr(cfg.Redis.Addr),
				redisclient.WithPassword(cfg.Redis.Password),
				redisclient.WithDB(cfg.Redis.DB),
			),
			redis.WithoutShutdownHandler(),
		)

		servicePublisherManager := redis.New(
			redis.WithClientOptions(
				redisclient.WithAddr(cfg.Redis.Addr),
				redisclient.WithPassword(cfg.Redis.Password),
				redisclient.WithDB(cfg.Redis.DB),
			),
			redis.WithoutShutdownHandler(),
		)

		controllerPublisherManager := redis.New(
			redis.WithClientOptions(
				redisclient.WithAddr(cfg.Redis.Addr),
				redisclient.WithPassword(cfg.Redis.Password),
				redisclient.WithDB(cfg.Redis.DB),
			),
			redis.WithoutShutdownHandler(),
		)

		if cfg.Telemetry.Enabled {
			if err := serviceSubscriberManager.SetTelemetryManager(telemetryManager); err != nil {
				return nil, fmt.Errorf("init messaging service subscriber redis manager: set telemetry manager: %w", err)
			}
			if err := controllerSubscriberManager.SetTelemetryManager(telemetryManager); err != nil {
				return nil, fmt.Errorf("init messaging controller subscriber redis manager: set telemetry manager: %w", err)
			}
			if err := servicePublisherManager.SetTelemetryManager(telemetryManager); err != nil {
				return nil, fmt.Errorf("init messaging service publisher redis manager: set telemetry manager: %w", err)
			}
			if err := controllerPublisherManager.SetTelemetryManager(telemetryManager); err != nil {
				return nil, fmt.Errorf("init messaging controller publisher redis manager: set telemetry manager: %w", err)
			}
		}

		servicesubscriber, err = redissub.New(
			opts.Name,
			redissub.WithClient(
				serviceSubscriberManager.Client(),
			),
		)
		if err != nil {
			return nil, fmt.Errorf("init messaging redis service subscriber: %w", err)
		}

		controllersubscriber, err = redissub.New(
			uuid.NewString(),
			redissub.WithClient(
				controllerSubscriberManager.Client(),
			),
			redissub.WithOldestId("$"),
		)
		if err != nil {
			return nil, fmt.Errorf("init messaging redis controller subscriber: %w", err)
		}

		servicepublisher, err = redispub.New(
			redispub.WithClient(
				servicePublisherManager.Client(),
			),
		)
		if err != nil {
			return nil, fmt.Errorf("init messaging redis service publisher: %w", err)
		}

		controllerpublisher, err = redispub.New(
			redispub.WithClient(
				controllerPublisherManager.Client(),
			),
		)
		if err != nil {
			return nil, fmt.Errorf("init messaging redis controller publisher: %w", err)
		}
	default:
		return nil, fmt.Errorf("messaging transport not implemented: %s", cfg.Messaging.Transport)
	}

	service, err := messaging.New(
		messaging.WithSubscriber(servicesubscriber),
		messaging.WithPublisher(servicepublisher),
	)
	if err != nil {
		return nil, fmt.Errorf("init messaging service manager: %w", err)
	}

	controller, err := messaging.New(
		messaging.WithSubscriber(controllersubscriber),
		messaging.WithPublisher(controllerpublisher),
	)
	if err != nil {
		return nil, fmt.Errorf("init messaging controller manager: %w", err)
	}

	if cfg.Telemetry.Enabled {
		service.SetTelemetryManager(telemetryManager)
		controller.SetTelemetryManager(telemetryManager)
	}

	return &messmanager{
		service:    service,
		controller: controller,
	}, nil
}

func newGRPCServerManager(
	cfg *Config,
	telemetryManager telemetry.Manager,
	authInterceptor authinterceptor.Interceptor,
	controllerInterceptor controllergrpcinterceptor.Interceptor,
) (grpcserver.Manager, error) {
	manager, err := grpcserver.New(
		grpcserver.WithListenerOptions(
			grpcserverlistener.WithHostname(cfg.GRPCServer.Host),
			grpcserverlistener.WithPort(cfg.GRPCServer.Port),
		),
		grpcserver.WithCoreOptions(
			grpcservercore.WithSharedWriteBuffer(cfg.GRPCServer.SharedWriteBuffer),
			grpcservercore.WithWriteBufferSize(cfg.GRPCServer.WriteBufferSize),
			grpcservercore.WithReadBufferSize(cfg.GRPCServer.ReadBufferSize),
			grpcservercore.WithInitialWindowSize(cfg.GRPCServer.InitialWindowSize),
			grpcservercore.WithInitialConnWindowSize(cfg.GRPCServer.InitialConnWindowSize),
			grpcservercore.WithKeepaliveParams(
				keepalive.ServerParameters{
					MaxConnectionIdle:     cfg.GRPCServer.KeepaliveMaxConnectionIdle,
					MaxConnectionAge:      cfg.GRPCServer.KeepaliveMaxConnectionAge,
					MaxConnectionAgeGrace: cfg.GRPCServer.KeepaliveMaxConnectionAgeGrace,
					Time:                  cfg.GRPCServer.KeepaliveTime,
					Timeout:               cfg.GRPCServer.KeepaliveTimeout,
				},
			),
			grpcservercore.WithKeepaliveEnforcementPolicy(
				keepalive.EnforcementPolicy{
					MinTime:             cfg.GRPCServer.KeepaliveEnforcementPolicyMinTime,
					PermitWithoutStream: cfg.GRPCServer.KeepaliveEnforcementPolicyPermitWithoutStream,
				},
			),
			grpcservercore.WithMaxRecvMsgSize(cfg.GRPCServer.MaxRecvMsgSize),
			grpcservercore.WithMaxSendMsgSize(cfg.GRPCServer.MaxSendMsgSize),
			grpcservercore.WithMaxConcurrentStreams(cfg.GRPCServer.MaxConcurrentStreams),
			grpcservercore.WithChainUnaryInterceptor(
				grpcserver.UnaryRecoveryInterceptor,
				grpcserver.UnaryClientInfoInterceptor,
				grpcserver.UnaryDomainInterceptor(cfg.Service.Name),
				grpcserver.UnaryTelemetryInterceptor(telemetryManager),
				grpcserver.UnaryLoggingInterceptor,
				grpcserver.UnaryErrorsInterceptor,
				controllerInterceptor.UnaryHandle,
				authInterceptor.UnaryHandle,
			),
			grpcservercore.WithChainStreamInterceptor(
				grpcserver.StreamRecoveryInterceptor,
				grpcserver.StreamContextInterceptor,
				grpcserver.StreamDomainInterceptor(cfg.Service.Name),
				grpcserver.StreamTelemetryInterceptor(telemetryManager),
				grpcserver.StreamLoggingInterceptor,
				grpcserver.StreamErrorsInterceptor,
				controllerInterceptor.StreamHandle,
				authInterceptor.StreamHandle,
			),
			grpcservercore.WithConnectionTimeout(cfg.GRPCServer.ConnectionTimeout),
			grpcservercore.WithMaxHeaderListSize(DefaultGRPCServerMaxHeaderListSize),
			grpcservercore.WithHeaderTableSize(cfg.GRPCServer.HeaderTableSize),
			grpcservercore.WithNumStreamWorkers(cfg.GRPCServer.NumStreamWorkers),
			grpcservercore.WithWaitForHandlers(DefaultGRPCServerWaitForHandlers),
		),
	)
	if err != nil {
		return nil, fmt.Errorf("init grpc server: %w", err)
	}

	// Enable reflection
	if cfg.GRPCServer.Reflection {
		manager.EnableReflection()
	}

	return manager, nil
}

func newGRPCHealthServer(
	grpcServerManager grpcserver.Manager,
) (*health.Server, error) {
	server := health.NewServer()

	healthpb.RegisterHealthServer(
		grpcServerManager.Core(),
		server,
	)

	server.SetServingStatus(
		"",
		healthpb.HealthCheckResponse_NOT_SERVING,
	)

	return server, nil
}

func newControllerClientWorker(
	cfg *Config,
	opts *Options,
	telemetryManager telemetry.Manager,
) (controllerclientworker.Worker, error) {
	// Create client manager
	clientManager, err := grpcclient.New(
		cfg.Controller.Server,
		grpcclient.WithCoreOptions(
			grpcclientcore.WithTransportCredentials(insecure.NewCredentials()),
			grpcclientcore.WithChainUnaryInterceptor(
				grpcclient.UnaryTelemetryInterceptor(telemetryManager),
			),
			grpcclientcore.WithChainStreamInterceptor(
				grpcclient.StreamTelemetryInterceptor(telemetryManager),
			),
		),
	)
	if err != nil {
		return nil, fmt.Errorf("new controller instances grpc client manager: %w", err)
	}

	// Create client worker
	clientWorker, err := controllerclientworker.Init(
		&controllerclientworker.Options{
			ClientManager: clientManager,
			Token:         cfg.Controller.Token,
			Name:          opts.Name,
			Version:       opts.Version,
			ServiceDescriptors: []protoreflect.FileDescriptor{
				authservicev1.File_microcore_auth_service_v1_roles_proto,
				authservicev1.File_microcore_auth_service_v1_sessions_proto,
				authservicev1.File_microcore_auth_service_v1_tokens_proto,
				authservicev1.File_microcore_auth_service_v1_policies_proto,
			},
			Host:     cfg.Controller.InstranceAdverise.Host,
			Port:     cfg.Controller.InstranceAdverise.Port,
			System:   false,
			Platform: true,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("init controller client worker: %w", err)
	}

	return clientWorker, nil
}

func newControllerInterceptorMethods(
	ctx context.Context,
	messmanager *messmanager,
) (controllergrpcinterceptormethods.Methods, error) {
	methods, err := controllergrpcinterceptormethods.Init(
		ctx,
		&controllergrpcinterceptormethods.Options{
			MessagingManager: messmanager.controller,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("init controller grpc interceptor methods: %w", err)
	}

	return methods, nil
}

func newAuditClient(
	cfg *Config,
	messmanager *messmanager,
) (auditclient.Client, error) {
	client, err := auditclient.Init(
		&auditclient.Options{
			MessagingManager: messmanager.service,
			ServiceToken:     cfg.Service.Token,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("init audit client %w", err)
	}

	return client, nil
}

// Auth

func newAuthAuthorizerRoles(
	service rolesip.Roles,
) (authroles.Roles, error) {
	roles, err := authorizerroles.Init(
		&authorizerroles.Options{
			Service: service,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("init auth authorizer roles: %w", err)
	}

	return roles, nil
}

func newAuthAuthorizerPolicies(
	service policiesip.Policies,
) (authpolicies.Policies, error) {
	policies, err := authorizerpolicies.Init(
		&authorizerpolicies.Options{
			Service: service,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("init auth authorizer roles: %w", err)
	}

	return policies, nil
}

func newAuthAuthorizer(
	validator tokensvalidatorop.Validator,
	authroles authroles.Roles,
	authpolicies authpolicies.Policies,
	telemetryManager telemetry.Manager,
) (authauthorizer.Authorizer, error) {
	authorizer, err := authauthorizer.Init(
		&authauthorizer.Options{
			Validator: validator,
			Roles:     authroles,
			Policies:  authpolicies,
			Telemetry: telemetryManager,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("init auth authorizer: %w", err)
	}

	return authorizer, nil
}

// Outbound adapter

func newSessionsRepositoryOutboundAdapter(
	redisManager redis.Manager,
) (sessionsrepositoryop.Repository, error) {
	adapter, err := sessionsrepositoryoa.Init(
		&sessionsrepositoryoa.Options{
			RedisManager: redisManager,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("init sessions repository outbound adapter: %w", err)
	}
	return adapter, nil
}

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

func newRolesReconcilerOutboundAdapter() (rolesreconcilerop.Reconciler, error) {
	adapter, err := rolesreconcileroa.Init()
	if err != nil {
		return nil, fmt.Errorf("init roles reconciler outbound adapter: %w", err)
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

func newPoliciesReconcilerOutboundAdapter(
	repository policiesrepositoryop.Repository,
) (policiesreconcilerop.Reconciler, error) {
	adapter, err := policiesreconcileroa.Init()
	if err != nil {
		return nil, fmt.Errorf("init policies reconciler outbound adapter: %w", err)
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

func newSessionsService(
	repository sessionsrepositoryop.Repository,
) (sessionsip.Sessions, error) {
	service, err := sessionss.Init(
		&sessionss.Options{
			Repository: repository,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("init sessions service: %w", err)
	}
	return service, nil
}

func newRolesService(
	repository rolesrepositoryop.Repository,
	projection rolesprojectionop.Projection,
	sync rolessyncop.Sync,
	messmanager *messmanager,
) (rolesip.Roles, error) {
	service, err := roless.Init(
		&roless.Options{
			Repository:       repository,
			Projection:       projection,
			Sync:             sync,
			MessagingManager: messmanager.service,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("init roles service: %w", err)
	}
	return service, nil
}

func newTokensService(
	tokens tokensop.Tokens,
	repository tokensrepositoryop.Repository,
	sessionsRepository sessionsrepositoryop.Repository,
	messmanager *messmanager,
) (tokensip.Tokens, error) {
	service, err := tokenss.Init(
		&tokenss.Options{
			Tokens:             tokens,
			Repository:         repository,
			SessionsRepository: sessionsRepository,
			MessagingManager:   messmanager.service,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("init tokens service: %w", err)
	}
	return service, nil
}

func newPoliciesService(
	repository policiesrepositoryop.Repository,
	projection policiesprojectionop.Projection,
	sync policiessyncop.Sync,
	messmanager *messmanager,
) (policiesip.Policies, error) {
	service, err := policiess.Init(
		&policiess.Options{
			Repository:       repository,
			Projection:       projection,
			Sync:             sync,
			MessagingManager: messmanager.service,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("init policies service: %w", err)
	}
	return service, nil
}

// GRPC handler

func newRolesGRPCHandler(
	auditClient auditclient.Client,
	rolesService rolesip.Roles,
) (authservicev1.RolesServiceServer, error) {
	h, err := rolesgrpcv1.Init(
		&rolesgrpcv1.Options{
			AuditClient: auditClient,
			Service:     rolesService,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("init roles grpc handler: %w", err)
	}
	return h, nil
}

func newTokensGRPCHandler(
	auditClient auditclient.Client,
	tokensService tokensip.Tokens,
) (authservicev1.TokensServiceServer, error) {
	h, err := tokensgrpcv1.Init(
		&tokensgrpcv1.Options{
			AuditClient: auditClient,
			Service:     tokensService,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("init tokens grpc handler: %w", err)
	}
	return h, nil
}

func newSessionsGRPCHandler(
	auditClient auditclient.Client,
	sessionsService sessionsip.Sessions,
) (authservicev1.SessionsServiceServer, error) {
	h, err := sessionsgrpcv1.Init(
		&sessionsgrpcv1.Options{
			AuditClient: auditClient,
			Service:     sessionsService,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("init sessions grpc handler: %w", err)
	}
	return h, nil
}

func newPoliciesGRPCHandler(
	auditClient auditclient.Client,
	policiesService policiesip.Policies,
) (authservicev1.PoliciesServiceServer, error) {
	h, err := policiesgrpcv1.Init(
		&policiesgrpcv1.Options{
			AuditClient: auditClient,
			Service:     policiesService,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("init policies grpc handler: %w", err)
	}
	return h, nil
}

// Messaging handlers

func newRolesMessagingHandler(
	service rolesip.Roles,
	messmanager *messmanager,
) (rolesmessv1a.Roles, error) {
	handler, err := rolesmessv1a.Init(
		&rolesmessv1a.Options{
			Service:          service,
			MessagingManager: messmanager.service,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("init roles messaging handler: %w", err)
	}
	return handler, nil
}

func newTokensMessagingHandler(
	service tokensip.Tokens,
	messmanager *messmanager,
) (tokensmessv1a.Tokens, error) {
	handler, err := tokensmessv1a.Init(
		&tokensmessv1a.Options{
			Service:          service,
			MessagingManager: messmanager.service,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("init tokens messaging handler: %w", err)
	}
	return handler, nil
}

func newPoliciesMessagingHandler(
	service policiesip.Policies,
	messmanager *messmanager,
) (policiesmessv1a.Policies, error) {
	handler, err := policiesmessv1a.Init(
		&policiesmessv1a.Options{
			Service:          service,
			MessagingManager: messmanager.service,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("init policies messaging handler: %w", err)
	}
	return handler, nil
}

// GRPC interceptor

func newAuthGRPCInterceptor(
	authorizer authauthorizer.Authorizer,
) (authinterceptor.Interceptor, error) {
	interceptor, err := authinterceptor.Init(
		&authinterceptor.Options{
			Authorizer: authorizer,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("init auth grpc interceptor: %w", err)
	}

	return interceptor, nil
}

func newControllerGRPCInterceptor(
	methods controllergrpcinterceptormethods.Methods,
) (controllergrpcinterceptor.Interceptor, error) {
	interceptor, err := controllergrpcinterceptor.Init(
		&controllergrpcinterceptor.Options{
			Methods: methods,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("init controller grpc interceptor: %w", err)
	}

	return interceptor, nil
}

func newServer(
	config *Config,
	opts *Options,
	logger *slog.Logger,
	grpcServerManager grpcserver.Manager,
	grpcHealthServer *health.Server,
	controllerWorker controllerclientworker.Worker,
	messmanager *messmanager,
	// GRPC handlers
	rolesGRPCHandler authservicev1.RolesServiceServer,
	tokensGRPCHandler authservicev1.TokensServiceServer,
	sessionsGRPCHandler authservicev1.SessionsServiceServer,
	policiesGRPCHandler authservicev1.PoliciesServiceServer,
	// Messaging handler
	rolesMessagingHandler rolesmessv1a.Roles,
	tokensMessagingHandler tokensmessv1a.Tokens,
	policiesMessagingHandler policiesmessv1a.Policies,
	// Roles
	rolesProjection rolesprojectionop.Projection,
	rolesReconciler rolesreconcilerop.Reconciler,
	rolesSync rolessyncop.Sync,
	// Policies
	policiesProjection policiesprojectionop.Projection,
	policiesReconciler policiesreconcilerop.Reconciler,
	policiesSync policiessyncop.Sync,
) *Server {
	return &Server{
		Config:  config,
		Options: opts,
		Logger:  logger,
		Controller: &Controller{
			Worker: controllerWorker,
		},
		Transport: &Transport{
			GRPC: &GRPCTransport{
				ServerManager: grpcServerManager,
				HealthServer:  grpcHealthServer,
				Handler: &GRPCTransportHandler{
					Roles:    rolesGRPCHandler,
					Tokens:   tokensGRPCHandler,
					Sessions: sessionsGRPCHandler,
					Policies: policiesGRPCHandler,
				},
			},
			Messaging: &MessagingTransport{
				Manager: messmanager.service,
				Handler: &MessagingTransportHandler{
					Roles:    rolesMessagingHandler,
					Tokens:   tokensMessagingHandler,
					Policies: policiesMessagingHandler,
				},
			},
		},
		Roles: &Roles{
			Projection: rolesProjection,
			Reconciler: rolesReconciler,
			Sync:       rolesSync,
		},
		Policies: &Policies{
			Projection: policiesProjection,
			Reconciler: policiesReconciler,
			Sync:       policiesSync,
		},
	}
}
