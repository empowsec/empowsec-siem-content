# Security policy

## Reporting a vulnerability

Please report security issues privately to **support@empowsec.com** with "Security" in the subject.
Do not open a public issue for a security problem.

Include what you found, where (file, template or query), how to reproduce it and what an attacker
could do with it. We confirm receipt within three business days and keep you informed until the
issue is resolved.

This covers the content of this repository: ARM templates, queries, rules, the Splunk app, the
Elastic templates and the tools. For issues in the EmpowSec service itself, use the same address.

## Handling secrets

- Never commit tokens, API keys, Logic App URLs (they contain a signature) or signing secrets.
- `tools/send_samples.py` reads credentials only from environment variables.
- All samples in `samples/` are synthetic (example.com, example.net addresses).

## Supported versions

Only the latest release receives fixes.
