from pathlib import Path

from infra.policy.terraform_guardrails import check

TF = Path(__file__).parent.parent / "infra" / "terraform" / "main.tf"


def test_repo_terraform_passes_guardrails():
    assert check(TF.read_text()) == []


def test_guardrail_catches_regression():
    broken = TF.read_text().replace("enable_key_rotation     = true", "enable_key_rotation     = false")
    assert any("KMS key rotation" in f for f in check(broken))


def test_guardrail_catches_public_acl():
    assert any("Public ACL" in f for f in check(TF.read_text() + '\nacl    = "public-read"\n'))
