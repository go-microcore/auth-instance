# ADR-0001: Asymmetric JWT Signing

**Status:** Accepted

## Context

Microcore uses JSON Web Tokens (JWT) to authenticate requests between services and represent authenticated accounts and services.

As the platform grows, each service must be able to verify JWTs locally without making a synchronous call to the Auth Service for every request. At the same time, token issuance must remain the responsibility of the Auth Service.

The architecture must separate token issuance from token verification, minimize the distribution of sensitive secrets, and support the secure operation of a distributed system.

## Alternatives Considered

- **RS256:** Asymmetric signing based on RSA. It provides broad compatibility across platforms and libraries but requires larger keys and signatures.
- **ES256:** Asymmetric signing based on ECDSA using the P-256 elliptic curve. It provides compact keys and signatures but introduces additional implementation considerations associated with ECDSA.
- **EdDSA (Ed25519):** Asymmetric signing based on Ed25519. It provides compact keys and signatures, high signing and verification performance, and a straightforward key management model.

## Decision

Microcore adopts **EdDSA based on Ed25519** as its JWT signing algorithm.

The Auth Service owns the private key and uses it to issue JWTs. Other services receive the corresponding public key and use it to verify token signatures locally.

The private key must not be distributed among services. JWT verification must explicitly allow the EdDSA algorithm and reject tokens signed using unsupported algorithms.

## Consequences

- Each service can verify JWT signatures locally without making synchronous calls to the Auth Service.
- Only components possessing the private key can produce signatures corresponding to that key.
- The public key can be distributed among services without granting them the ability to sign tokens.
- Request processing becomes less dependent on the availability of the Auth Service.
- Secure private key storage, public key distribution, and key rotation become separate operational responsibilities.
- Support for the JWT `kid` header is recommended to identify keys during rotation.
- Successful signature verification does not establish that a token or session has not been revoked. Token revocation and authorization policy updates require separate mechanisms.

## References

- [RFC 8037 — CFRG Elliptic Curve Algorithms for JOSE](https://www.rfc-editor.org/rfc/rfc8037)
- [RFC 7515 — JSON Web Signature (JWS)](https://www.rfc-editor.org/rfc/rfc7515)
- [RFC 7519 — JSON Web Token (JWT)](https://www.rfc-editor.org/rfc/rfc7519)