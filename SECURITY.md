# Security Policy

## Reporting a vulnerability

Do not report security vulnerabilities in public issues. Use the private
[GitHub Security Advisory](https://github.com/orbit-projects/orbit-secrets-ibm/security/advisories/new)
reporting flow. Include affected versions, a concise impact description, and safe reproduction
details. Do not include live credentials, secret values, or customer data.

Maintainers will acknowledge reports, assess impact, coordinate a fix, and publish an advisory
when disclosure is appropriate. The adapter is currently an unpublished alpha and has no declared
support window yet.

## Security boundaries

The adapter sends an IBM IAM token only to its configured HTTPS Secrets Manager endpoint. Configure
that endpoint as trusted infrastructure. IAM scope, network access, secret-group policy, and runtime
secret consumption remain the deployer's responsibility. The adapter never logs secret payloads or
raw provider error bodies.
