# Operations

## Configuration

Provide an IBM Secrets Manager instance endpoint and an IBM Cloud API key through
`IBMSecretsConfig` or `IBMCLOUD_API_KEY`. Use an API key injected from a secret store or a
short-lived workload identity mechanism; never place it in source, command arguments, or logs.
The service URL must point to the intended IBM instance and use HTTPS. Custom/private endpoint
selection is a trusted deployment choice because the adapter presents an IAM bearer token there.

Use the smallest IAM policy that grants `secrets-manager.secret-version.read` on the intended
Secrets Manager instance and secret group. The provider needs no write, list, delete, rotation, or
administrative permission.

## Timeout and concurrency

`request_timeout_seconds` bounds the complete operation, including IAM exchange and semaphore
wait. `max_concurrency` limits the number of concurrent operations sharing one HTTP client. The
adapter does not retry automatically; applications can retry only normalized retryable failures
with an idempotent read policy.

## Shutdown

Use `async with IBMSecretsProvider(...)` or await `aclose()` during application shutdown. Closing
blocks new reads, waits for active reads, then closes the owned HTTP client. A cancellation during
shutdown can be followed by another `aclose()` call to finish cleanup.

## Diagnostics

Orbit errors contain stable safe codes and generic messages. Keep any provider-side logs governed
by IBM and deployment policy; do not log request/response bodies, bearer tokens, API keys, or
secret payloads.
