# SecureShip

An end-to-end security engineering portfolio project: a deliberately small API built secure-by-design, a detection pipeline that catches attacks against it, and cloud infrastructure and CI that enforce security automatically.

| Area | What it demonstrates | Where |
|---|---|---|
| Application security | Secure auth, rate limiting, lockout, IDOR protection, input validation, security headers | `app/` |
| Detection engineering | Sigma-style rules mapped to MITRE ATT&CK, stateful detector, tests on attack and benign logs | `detections/` |
| Cloud security / IaC | Hardened S3 + KMS + least-privilege IAM in Terraform, policy-as-code guardrails | `infra/` |
| DevSecOps | CI with SAST, dependency audit, secrets scan, IaC scan, container scan | `.github/workflows/` |
| Threat modeling | STRIDE analysis mapping each threat to a control and a test | `docs/THREAT_MODEL.md` |

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pytest -q

# Run the API locally
export SECURESHIP_SECRET="$(python -c 'import secrets; print(secrets.token_hex(32))')"
python -m app.main

# Run the detector against sample logs
python -m detections.detector detections/sample_logs/attack.jsonl
python -m detections.detector detections/sample_logs/benign.jsonl   # no alerts

# Run the Terraform guardrails
python infra/policy/terraform_guardrails.py
```

## Design decisions

- **Fail closed:** the app refuses to start without a signing secret.
- **No enumeration:** unknown user and wrong password return identical responses.
- **Defence in depth:** rate limiting at the IP level plus lockout at the account level.
- **Logs as a product:** every security-relevant event is emitted as structured JSON so detections can consume it directly.
- **Security as tests:** every threat in the model maps to an automated test or CI check.

## Example detector output

```
{"attack": ["attack.credential_access", "attack.t1110.001"], "count": 5, "level": "high", "rule_id": "SS-001", ...}
```

## Limitations

See the "Known limitations" section of [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). Being clear about what this project does not cover is part of the point.

## Roadmap

- [ ] Ship logs to Elastic/Splunk and convert Sigma rules with `sigma-cli`
- [ ] TOTP-based MFA and token revocation
- [ ] OWASP ZAP baseline scan in CI
- [ ] Deploy to a free-tier cloud account and capture real CloudTrail findings
