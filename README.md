# Microcore Auth Instance

[![Release](https://github.com/go-microcore/auth-instance/actions/workflows/release.yaml/badge.svg)](https://github.com/go-microcore/auth-instance/actions/workflows/release.yaml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Docker Pulls](https://img.shields.io/docker/pulls/microcorelab/auth-instance.svg)](https://hub.docker.com/r/microcorelab/auth-instance)

> **⚠️ Release Candidate — Not Production Ready**
>
> This project is currently in Release Candidate (RC) status and is not yet recommended for production use. The core architecture and public APIs are established, but the project is still undergoing production hardening, including further testing, operational validation, and refinement of edge cases. The current release is intended for evaluation, development, experimentation, and early adoption. Production readiness is planned for a future stable release.

Auth Instance is the trust layer for the entire Microcore platform: it issues and validates credentials, manages user sessions, enforces access rules, and turns identity into policy-aware authorization instead of brittle, service-local checks. Built for platform teams that want security to be composable, auditable, and portable across services, it combines JWT-based token lifecycle management, session governance, RBAC, MFA requirements, and service token support in one cohesive security backbone. Instead of scattering auth logic across every service, Microcore centralizes it so applications can be protected by policy, not by custom middleware. For engineers designing internal platforms, SaaS products, or multi-service ecosystems, this is the kind of control plane that turns security from an afterthought into infrastructure. It is a security runtime for modern distributed systems, not just a login service.

## Features

- JWT issuance and refresh flow
  - Access and refresh token generation
  - Token renewal with validation and rotation semantics
  - Token payload parsing and trust enforcement

- Session management
  - Create, track, list, and terminate user sessions
  - Device-aware session metadata such as browser, OS, engine, IP, and user-agent details
  - Account-wide and device-specific session invalidation

- Role-based access control (RBAC)
  - Role creation, search, update, and deletion
  - Rule-based policy definition on a per-resource, per-action basis
  - Authorization checks against roles and rules

- Policy-aware middleware model
  - Security metadata embedded in service contracts
  - MFA requirement flags per protected action
  - access scope rules for protected and public endpoints

- MFA enforcement support
  - Integration of multi-factor policy checks into authorization decisions
  - Platform-level requirement for sensitive actions

- Service token support
  - Long-lived or operational tokens for automation, integrations, and service-to-service access
  - Search, delete, and lifecycle management for service tokens

- Cross-service trust model
  - Designed to be consumed by identity and application services as the central auth authority
  - Enables platform-wide security enforcement rather than local authentication duplication

## Documentation
[https://microcore.dev/services/auth/instance](https://microcore.dev/services/auth/instance)

## License

This project is licensed under the terms of the [MIT License](LICENSE).

Copyright © 2026 Microcore
