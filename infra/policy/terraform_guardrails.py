"""Policy-as-code guardrail for the Terraform in infra/terraform.

A deliberately small, dependency-free checker that fails CI if key security
controls are removed from main.tf. It complements (not replaces) tools like
Checkov or tfsec, which also run in the pipeline.
"""
import sys
from pathlib import Path

REQUIRED = {
    "KMS key rotation enabled": "enable_key_rotation     = true",
    "S3 public access fully blocked": "block_public_policy     = true",
    "S3 versioning enabled": 'status = "Enabled"',
    "KMS server-side encryption": 'sse_algorithm     = "aws:kms"',
    "TLS-only bucket policy": "aws:SecureTransport",
}

FORBIDDEN = {
    "Public ACL": 'acl    = "public-read"',
    "Wildcard IAM action": 'actions   = ["*"]',
    "Wildcard S3 action grant": 'actions   = ["s3:*"]\n    resources = ["*"]',
}


def check(text: str):
    failures = [f"missing: {name}" for name, needle in REQUIRED.items() if needle not in text]
    failures += [f"forbidden: {name}" for name, needle in FORBIDDEN.items() if needle in text]
    return failures


def main(argv):
    path = Path(argv[1]) if len(argv) > 1 else Path("infra/terraform/main.tf")
    failures = check(path.read_text())
    for f in failures:
        print(f"FAIL {f}")
    if not failures:
        print("PASS all guardrails satisfied")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
