# How to use this project to get hired

## Resume bullets (edit to match what you actually did)

- Built an end-to-end security project: hardened REST API, MITRE ATT&CK-mapped detection rules, Terraform-managed cloud log storage, and a CI pipeline with SAST, SCA, secrets, IaC and container scanning.
- Wrote 4 Sigma-style detections (brute force, password spraying, compromised-account, IDOR probing) with unit tests against attack and benign log sets.
- Authored a STRIDE threat model where each threat maps to a mitigation and an automated test.
- Enforced cloud security baselines (KMS rotation, S3 public-access block, TLS-only, least-privilege IAM) with policy-as-code checks that fail the build on regression.

## Questions to be ready for

1. **Why scrypt instead of SHA-256?** Password hashes must be slow and memory-hard to resist GPU cracking.
2. **Why return 404 instead of 403 for another user's note?** Avoids confirming the object exists.
3. **What false positives does SS-001 have?** Shared NAT; mention tuning thresholds and allow-listing.
4. **What's wrong with your in-memory rate limiter?** Per-process only; use Redis or WAF in production.
5. **How would you scale detection?** Ship to SIEM, convert Sigma with sigma-cli, add enrichment and alert routing.
6. **What would you add next?** MFA, token revocation, DAST, real deployment with CloudTrail.

## Make it stand out

- **Own it.** Change the app domain, add a rule or two of your own, and be able to explain every line.
- **Push to a public GitHub repo** with a green CI badge and a few meaningful commits (not one giant dump).
- **Write a short blog post** about one decision, e.g. "Detecting password spraying with 40 lines of Python".
- **Add a real deployment** and screenshots of detections firing.
- **Be honest about limits.** Interviewers trust candidates who name their own gaps.
