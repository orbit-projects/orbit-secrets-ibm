# Changelog

All notable changes to Orbit Secrets IBM are documented here.

## Unreleased

- Map HTTP 408 responses from IAM and Secrets Manager to the retryable unavailable category.
- Bound IBM IAM access-token characters, length, and lifetime before caching or sending the token.
- Add an opt-in IBM Secrets Manager read test using the real HTTPX transport.
- Verify wheel and source distribution installation and imports in CI.

## [0.1.0a1] - Unreleased

### Added

- Added an asynchronous IBM Cloud Secrets Manager adapter for Orbit's secret provider contract.
- Added bounded, sanitized arbitrary-secret reads, IBM IAM token handling, lifecycle management,
  package checks, and open-source development and security guidance.
- Documented the supported Python 3.11–3.14 range.
