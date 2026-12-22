# Security

## Assets and trust boundaries

Protected assets are the IBM Cloud API key, the short-lived IAM bearer token, and the arbitrary
secret payload returned by IBM Secrets Manager. The API key is exchanged with IBM IAM; the bearer
token is sent only to the configured Secrets Manager endpoint. The deployment trusts both
endpoints and the TLS trust store used by `httpx`.

The caller controls secret IDs, version references, and configuration. The provider validates
resource syntax before constructing a URL and validates the successful response before creating an
Orbit `SecretValue`. The configured endpoint remains trusted input because it receives the bearer
token.

## Credentials and permissions

Pass credentials with `SecretStr` or inject `IBMCLOUD_API_KEY` through a secret manager or workload
identity environment. IBM API keys are long-lived credentials; protect them accordingly and rotate
them under the account's credential policy. Use a dedicated service identity with only
`secrets-manager.secret-version.read` for the required resource scope.

## Secret handling

Values are never cached, logged, added to errors, or included in representations by this adapter.
The provider accepts only IBM arbitrary secrets and caps values at the shared Orbit maximum of one
mebibyte. `SecretValue.reveal()` returns immutable Python bytes; Python cannot guarantee their
zeroization. Callers must keep material short-lived and avoid logging, tracing, repr, or persistence.

## Residual limits

The adapter cannot prevent a caller from logging a revealed value, restrict the network route to a
configured endpoint, enforce IBM IAM policy, or erase immutable bytes from process memory. Use
deployment network controls, least-privilege IAM, and short-lived secret handoff patterns.
