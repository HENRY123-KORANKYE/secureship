terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.region
}

variable "region" {
  type    = string
  default = "eu-west-1"
}

variable "log_bucket_name" {
  type        = string
  description = "Globally unique name for the security log bucket"
}

data "aws_caller_identity" "current" {}

# Explicit key policy: only this AWS account's IAM can administer and use the key.
data "aws_iam_policy_document" "kms" {
  # checkov:skip=CKV_AWS_111:Standard AWS key policy; "*" resource means "this key" inside a key policy.
  # checkov:skip=CKV_AWS_356:Standard AWS key policy; "*" resource means "this key" inside a key policy.
  # checkov:skip=CKV_AWS_109:Root-account statement is required so IAM policies can govern the key; it is not an open grant.
  statement {
    sid       = "EnableAccountPermissions"
    actions   = ["kms:*"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"]
    }
  }
}

# KMS key so logs are encrypted with a customer-managed key that rotates.
resource "aws_kms_key" "logs" {
  description             = "SecureShip log encryption"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.kms.json
}

# Central bucket for application security logs.
resource "aws_s3_bucket" "logs" {
  # checkov:skip=CKV_AWS_18:This IS the log bucket; logging to itself would loop. A production setup would log to a separate audit bucket.
  # checkov:skip=CKV_AWS_144:Cross-region replication is out of scope for a single-region demo (cost). Production would replicate.
  # checkov:skip=CKV2_AWS_62:No downstream consumer for bucket events in this demo. Production would notify the SIEM pipeline.
  bucket = var.log_bucket_name
}

resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = aws_s3_bucket.logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "logs" {
  bucket = aws_s3_bucket.logs.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.logs.arn
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id
  rule {
    id     = "expire-old-logs"
    status = "Enabled"
    filter {}
    expiration {
      days = 365
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

# Deny any non-TLS access to the bucket.
data "aws_iam_policy_document" "tls_only" {
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.logs.arn, "${aws_s3_bucket.logs.arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "logs" {
  bucket = aws_s3_bucket.logs.id
  policy = data.aws_iam_policy_document.tls_only.json
}

# Least-privilege writer: can only put objects into the log bucket.
data "aws_iam_policy_document" "writer" {
  statement {
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.logs.arn}/*"]
  }
  statement {
    actions   = ["kms:GenerateDataKey"]
    resources = [aws_kms_key.logs.arn]
  }
}

resource "aws_iam_policy" "log_writer" {
  name   = "secureship-log-writer"
  policy = data.aws_iam_policy_document.writer.json
}
