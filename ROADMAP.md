# Roadmap

This roadmap records scoped work, not release promises. A checked item requires implementation and
review evidence; provider support must not be inferred from an unchecked idea.

## Alpha foundation

- [x] Implement async reads for IBM arbitrary secrets through the Orbit contract.
- [x] Exchange API keys for IAM tokens and apply finite request and concurrency limits.
- [x] Normalize provider failures without exposing IBM response content.
- [ ] Complete hosted Python 3.11–3.14 CI and package verification.
- [ ] Obtain opt-in compatibility evidence from an isolated IBM account.

## Follow-up evaluation

- [ ] Assess workload identity / IAM token injection without embedding long-lived API keys.
- [ ] Evaluate bounded streaming response handling if the IBM API response shape permits it.
- [ ] Consider other IBM secret types only after a typed Orbit contract and migration path are agreed.
- [ ] Document release and repository settings after organization configuration is verified.

No live-service or production-support claim is made by this roadmap.
