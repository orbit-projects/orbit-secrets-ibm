# Development

## Local setup

Use Python 3.11 through 3.14. Install the sibling `orbit-secrets` contract first so local
development validates the package against the checkout rather than an unrelated release:

```bash
python -m pip install -e ../orbit-secrets
python -m pip install -e '.[dev]'
```

Run the default checks from this repository root:

```bash
python -m pytest --cov=orbit_secrets_ibm --cov-report=term-missing
python -m ruff check src tests
python -m ruff format --check src tests
python -m mypy
python -m build
python scripts/check_package.py dist
python -m pip_audit --skip-editable
```

The CI matrix runs these checks on Python 3.11–3.14. Unit tests use deterministic HTTP fakes and
never require IBM credentials or a live service. A fake proves request construction, response
mapping, and lifecycle code; it does not prove live IBM compatibility, IAM grants, endpoint
availability, or deployment network policy.

## Change expectations

Keep provider behavior within `orbit-secrets.SecretProvider`. Add fake-backed tests for API
requests, normalized errors, cancellation, concurrency, and resource lifecycle when those paths
change. Do not include real secret values, tokens, keys, raw provider messages, or account data in
test fixtures. Update the closest documentation, changelog, and ADR when a caller-visible contract
changes. Keep live integration checks opt-in and use an isolated account with synthetic values.

## Packaging

The release artifact must contain the typed marker and public module, declare the supported Python
range and only the runtime dependencies used, and exclude source control, caches, test fixtures,
credentials, and unrelated files. CI inspects wheel and source archive contents before release.
