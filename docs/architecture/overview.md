# Architecture

Orbit Secrets IBM is an adapter between IBM Cloud Secrets Manager and the provider-neutral
`orbit-secrets.SecretProvider` contract.

```text
Application
    └── orbit-secrets.SecretProvider
          └── orbit-secrets-ibm.IBMSecretsProvider
                ├── IBM Cloud IAM token endpoint
                └── IBM Cloud Secrets Manager instance endpoint
```

`orbit-secrets` owns secret references, immutable returned values, normalized errors, and the
asynchronous provider lifecycle. This repository owns IBM secret ID and version syntax, IAM
token exchange, HTTP transport, IBM response validation, and HTTP status mapping. The adapter does
not own application configuration distribution, caching, retries, or secret rotation.

The first implementation supports IBM `arbitrary` secret payloads only. The shared Orbit contract
returns bytes; other IBM types have type-specific structures and need a deliberate mapping or a
typed capability extension before they can be added. Returning their JSON serialization as bytes
would create an ambiguous public contract, so those types fail with a safe unsupported-type error.

## Secret and version mapping

`SecretReference.name` is the IBM secret UUID. When `version` is omitted, the provider requests
IBM's `current` version alias. An explicit version is either an IBM version UUID or IBM's
`current`/`previous` alias. In every successful case, `SecretValue.version` is the immutable version
UUID returned by IBM, not the requested alias. The provider does not cache secret payloads, so
`refresh()` performs another API read.

## Lifecycle and errors

The HTTP client is created lazily and shared behind a configured concurrency semaphore. A close
operation stops admission, drains active requests, clears the cached IAM token, and closes the
owned HTTP client. One request has a finite total deadline, including waiting for a concurrency
slot and IAM token exchange. Cancellation propagates to the active HTTP request.

Provider status codes map to Orbit's normalized error classes. Raw IBM response messages, traces,
tokens, and payloads are not retained in errors. The adapter performs no automatic retry; callers
can use the normalized `retryable` flag with their shared retry policy.

## Decisions

- [ADR 0001: Arbitrary secrets and immutable version mapping](adr/0001-arbitrary-secret-mapping.md)
