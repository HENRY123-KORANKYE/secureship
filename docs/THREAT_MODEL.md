# SecureShip Threat Model (STRIDE)

## Scope and assets

A small authenticated notes API plus its logging pipeline and cloud log storage.

| Asset | Why it matters |
|---|---|
| User credentials | Account takeover |
| Notes (user data) | Confidentiality of user content |
| Signing secret | Forging tokens lets an attacker become any user |
| Security logs | Detection depends on their integrity and availability |

## Trust boundaries

1. Internet to API (untrusted clients)
2. API to SQLite database
3. API to log pipeline and S3 log bucket

## STRIDE analysis

| Threat | Example | Mitigation in this repo | Verified by |
|---|---|---|---|
| **S**poofing | Stolen or forged token | HMAC-signed tokens, 15 min TTL, constant-time compare, secret from environment | `test_tampered_token_rejected`, `test_expired_token_rejected` |
| **S**poofing | Credential stuffing / brute force | Rate limit, lockout after 5 failures, scrypt hashing | `test_rate_limit`, `test_account_lockout` |
| **T**ampering | SQL injection | Parameterised queries everywhere, strict username regex | `test_sql_injection_in_login_is_inert` |
| **T**ampering | Log tampering in storage | S3 versioning, KMS encryption, write-only IAM policy | `terraform_guardrails.py` |
| **R**epudiation | User denies action | Structured JSON security events with timestamp and source IP | Detection pipeline |
| **I**nformation disclosure | Username enumeration | Identical error for unknown user and wrong password, dummy hash work | `test_wrong_password_generic_error` |
| **I**nformation disclosure | IDOR / BOLA on notes | Ownership check on every object read, returns 404 | `test_idor_blocked` |
| **I**nformation disclosure | Public log bucket | Public access block, TLS-only policy, CMK encryption | Checkov + guardrail script |
| **D**enial of service | Large bodies, login floods | 16 KB body cap, per-IP rate limit | `test_rate_limit` |
| **E**levation of privilege | Container breakout | Non-root user, slim base image, Trivy scan in CI | CI `container` job |

## Detection coverage (MITRE ATT&CK)

| Rule | Technique | Level |
|---|---|---|
| SS-001 Brute force | T1110.001 Password Guessing | high |
| SS-002 Password spray | T1110.003 Password Spraying | high |
| SS-003 Success after failures | T1078 Valid Accounts | critical |
| SS-004 IDOR probing | T1190 Exploit Public-Facing Application | medium |

## Known limitations (be upfront about these)

- Rate limiting is in-memory and per process; behind multiple workers or a load balancer it should move to Redis or the edge (WAF).
- No MFA, no token revocation list, no refresh tokens.
- `request.remote_addr` assumes no proxy; behind a proxy, trust `X-Forwarded-For` only from known hops.
- SQLite is for demo purposes; production would use a managed database with least-privilege credentials.
- Detections are threshold-based and will produce false positives behind shared NAT.

## Accepted risks

| Finding | Why it is accepted | Where recorded |
|---|---|---|
| CVE-2025-47273 (setuptools) flagged by Trivy | Trivy reads pip's bundled SBOM, which lists setuptools 70.3.0 because pip vendors `pkg_resources`. The vulnerable `package_index` module is not shipped, and setuptools is not installed in the image. | `.trivyignore` (re-review when pip updates its vendored copy) |

## Next steps

1. Ship logs to a real SIEM (Elastic or Splunk) and convert the Sigma rules with `sigma-cli`.
2. Add MFA (TOTP) and token revocation.
3. Add a DAST stage (OWASP ZAP baseline scan) against a deployed test instance.
