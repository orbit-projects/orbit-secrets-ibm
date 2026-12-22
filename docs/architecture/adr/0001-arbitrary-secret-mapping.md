# ADR 0001: Arbitrary secrets and immutable version mapping

- **Status:** Accepted
- **Date:** 2026-12-23

## Context

Orbit's `SecretProvider` returns bytes and an immutable version identifier. IBM Secrets Manager
supports multiple secret types whose payload structures differ. IBM's arbitrary type returns a
text payload and exposes version reads by secret ID and version ID (or `current`/`previous` alias).

## Decision

The initial adapter supports only IBM arbitrary secrets. References use IBM secret UUIDs and may
select an immutable version UUID or the documented aliases. Reads always use the version endpoint,
including the implicit `current` case, so the returned Orbit version is IBM's immutable version ID.
Arbitrary payloads are UTF-8 encoded into bytes. Other secret types produce a normalized,
non-retryable unsupported-type error.

The adapter uses IBM IAM API-key token exchange and the caller-configured Secrets Manager
instance endpoint. It caches only the short-lived IAM token, never the secret payload. Automatic
retries and secret writes are outside this adapter's responsibilities.

## Consequences

Applications get a direct byte-oriented path for arbitrary secrets without receiving a provider
JSON object. IBM structured credential types remain unavailable through this contract until their
mapping is specified and reviewed. The API key and endpoint are trusted configuration; IAM
permissions and network policy must be scoped by the deployment.
