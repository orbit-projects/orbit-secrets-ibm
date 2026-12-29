# Development

## Local setup

Use Python 3.11 through 3.14. Install the sibling `orbit-secrets` contract first so local
development validates the package against the checkout rather than an unrelated release:

```bash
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

## Release readiness

CI installs the built wheel and source distribution into separate temporary targets without
resolving dependencies, then verifies imports come from each installed archive. The existing
package-content inspection remains in place. These checks do not establish installation against
independently published dependency releases.

Before publishing a release, verify the candidate revision and every built artifact:

- Require hosted Python 3.11–3.14 quality jobs, dependency audit, wheel/source builds, and package
  inspection to pass on the release commit. Confirm the archive contains the expected module and
  typed marker and excludes test data and local configuration.
- Review the supported `httpx` and `pydantic` ranges against request signing, async transport, and
  secret configuration behavior. Keep compatibility evidence and dependency bounds aligned.
- Preserve fake HTTP coverage for IAM token exchange and expiry, arbitrary-secret reads by UUID,
  version aliases, UTF-8 value bounds, sanitized provider errors, retries, cancellation, bounded
  concurrency, and client shutdown. Fake responses do not prove IBM service compatibility.
- Verify workload identity or service-ID guidance, narrowly scoped
  `secrets-manager.secret-version.read` permission, HTTPS endpoint validation, and protection of
  IAM tokens and API keys. Review the trusted-configuration boundary for custom private endpoints.
- Confirm alpha status, supported Python versions, changelog, README, and the artifact inspection
  script agree. Do not describe unsupported secret types or write/rotation operations as available.

Optional IBM validation must use an isolated non-production account and synthetic arbitrary secret
with read-only access. Record the account/region and SDK evidence without storing keys, tokens, or
secret values in CI output or release materials.

To exercise the real HTTPX transport, set `ORBIT_IBM_SECRETS_SERVICE_URL`, `ORBIT_IBM_SECRET_ID`,
and `IBMCLOUD_API_KEY` for that non-production resource. Set `ORBIT_IBM_SECRET_VERSION` to a version
UUID to test an explicit version; omit it to read the current version. Then run:

```bash
python -m pytest -m live tests/integration/test_ibm_live.py
```

The test checks the returned version and payload size only. It does not print or compare the secret
contents.
