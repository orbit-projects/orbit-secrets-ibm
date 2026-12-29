# Contributing to Orbit Secrets IBM

Read the [architecture](docs/architecture/overview.md), [operations](docs/operations/README.md),
and [security](docs/security/overview.md) guides before changing behavior. This repository owns
the IBM Cloud Secrets Manager adapter. Keep the provider-neutral secret contract in `orbit-secrets`
and IBM API behavior here.

Use Python 3.11 through 3.14. Check out `orbit-secrets` as a sibling, then install this project
and its development tools:

Install `orbit-secrets` from the package source configured for development. Then install this project and its development tools:

```bash
python -m pip install -e '.[dev]'
```

Run the local quality and packaging checks from this repository:

```bash
pytest --cov=orbit_secrets_ibm --cov-report=term-missing
ruff check src tests scripts
ruff format --check src tests scripts
mypy
python -m build
python scripts/check_package.py dist
pip-audit --skip-editable
```

Tests must use deterministic local fakes and must not require IBM credentials, live services, or
billable resources. Document timeout, cancellation, data handling, IAM permissions, and cleanup
when changing behavior. Include the Orbit Secrets compatibility range and validation performed in
pull requests. Never commit credentials, tokens, secret values, local environments, or build output.

Contributions are licensed under Apache-2.0.
