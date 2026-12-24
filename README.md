# Orbit Secrets IBM

`orbit-secrets-ibm` implements the asynchronous `SecretProvider` contract from
[`orbit-secrets`](https://github.com/orbit-projects/orbit-secrets) using IBM Cloud Secrets Manager.
The adapter reads IBM arbitrary secrets by secret ID and returns the resolved value as bounded
bytes with its immutable IBM version ID.

**Status:** unpublished alpha. Unit tests use deterministic fake HTTP responses. No live IBM Cloud
account, credentials, hosted CI, production support, or release readiness is implied until its
corresponding evidence is recorded.
The adapter supports Python 3.11 through 3.14; review the [changelog](CHANGELOG.md) when upgrading.

## Install

```bash
# Run from the Orbit workspace root after checking out these sibling repositories.
python -m pip install -e ./orbit-secrets -e ./orbit-secrets-ibm
```

## Resolve a secret

```python
from pydantic import SecretStr
from orbit_secrets import SecretReference
from orbit_secrets_ibm import IBMSecretsConfig, IBMSecretsProvider

provider = IBMSecretsProvider(
    IBMSecretsConfig(
        service_url="https://INSTANCE.REGION.secrets-manager.appdomain.cloud",
        api_key=SecretStr("provided-by-your-secret-injection-system"),
    )
)
try:
    value = await provider.resolve(SecretReference(name="IBM_SECRET_UUID"))
    password = value.reveal_text()
    # Hand the value directly to the component that needs it; do not log or persist it.
finally:
    await provider.aclose()
```

`SecretReference.name` is an IBM Secrets Manager secret UUID. `version` can be omitted to select
IBM's `current` alias or set to an IBM version UUID, `current`, or `previous`. The adapter returns
the version UUID from IBM even when an alias was requested. It supports only IBM `arbitrary`
secrets, whose payload is text encoded as UTF-8. Other secret types are rejected with a sanitized
operation error instead of being silently serialized into a different format.

## Identity and access

Supply an IBM Cloud API key through `IBMSecretsConfig.api_key` or `IBMCLOUD_API_KEY`. The adapter
exchanges it for a short-lived IBM IAM bearer token and reuses that token until shortly before
expiry. Configure a service ID or workload identity with least-privilege access to the intended
Secrets Manager instance and secret group. Reads use the IBM `secrets-manager.secret-version.read`
action; no create, update, delete, list, or rotation operation is implemented.

The service URL must be the endpoint for the intended IBM Secrets Manager instance. It must use
HTTPS and must not contain embedded credentials, query strings, or fragments. Treat custom private
endpoints as trusted configuration because the adapter sends the IAM token to that endpoint.

## Resource and error behavior

Requests use asynchronous HTTPS with finite timeouts and bounded concurrency. Secret values are not
cached; `refresh()` makes a fresh provider read. Cancellation propagates. `aclose()` blocks new
operations, waits for active requests, and closes the owned HTTP client. Retryable throttling,
transport, and server failures use Orbit's sanitized retryable error; permission failures and
missing secrets map to stable contract errors. Provider response bodies and raw exception text are
never copied into Orbit exceptions.

Orbit's secret contract bounds values at one mebibyte. Python cannot guarantee zeroization of
immutable byte strings returned by `SecretValue.reveal()`; keep values short-lived and never log
them. See [security](docs/security/overview.md) for the full trust boundary and limits.

## Documentation and development

Read the [architecture](docs/architecture/overview.md), [operations](docs/operations/README.md),
[security](docs/security/overview.md), and [development](docs/development/README.md) guides.

```bash
python -m pip install -e ../orbit-secrets -e '.[dev]'
pytest --cov=orbit_secrets_ibm --cov-report=term-missing
ruff check src tests
ruff format --check src tests
mypy
python -m build
python scripts/check_package.py dist
pip-audit --skip-editable
```

Live provider checks are not part of the default test suite. If added later, run them only against a
dedicated non-production IBM Cloud account and synthetic secret, with read-only IAM access. Never
record API keys, tokens, secret values, or raw provider responses.

Licensed under Apache-2.0; see [LICENSE](LICENSE).
