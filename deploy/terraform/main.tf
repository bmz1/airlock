terraform {
  required_version = ">= 1.6.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.50"
    }
  }
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "name_prefix" {
  type    = string
  default = "airlock"
}

variable "control_plane_role_arn" {
  description = "Exact IAM role ARN of airlock-server permitted to assume the S3 Files mount role."
  type        = string
}

variable "allowed_s3files_arns" {
  description = "Amazon S3 Files filesystem ARNs (arn:aws:s3files:<region>:<account>:file-system/fs-*) that sandboxes may mount via scoped STS session policies."
  type        = list(string)
  default     = []
}

variable "cleanup_retention_days" {
  description = "Days to retain objects explicitly tagged airlock-cleanup=true before automatic expiration."
  type        = number
  default     = 30
}

provider "aws" {
  region = var.region
}

data "aws_caller_identity" "current" {}

# Dedicated KMS key with automatic rotation for encrypting snapshots, archives, and build bundles.
resource "aws_kms_key" "state" {
  description             = "KMS key for ${var.name_prefix} S3 state bucket"
  deletion_window_in_days = 14
  enable_key_rotation     = true
}

# S3 bucket storing MicroVM image build bundles, reusable workspace snapshots, and >8h rollover archives.
resource "aws_s3_bucket" "state" {
  bucket = "${var.name_prefix}-state-${data.aws_caller_identity.current.account_id}-${var.region}"
}

resource "aws_s3_bucket_public_access_block" "state" {
  bucket                  = aws_s3_bucket.state.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "state" {
  bucket = aws_s3_bucket.state.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.state.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_policy" "state_tls_only" {
  bucket = aws_s3_bucket.state.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.state.arn, "${aws_s3_bucket.state.arn}/*"]
      Condition = {
        Bool = {
          "aws:SecureTransport" = "false"
        }
      }
    }]
  })
}

resource "aws_s3_bucket_lifecycle_configuration" "state" {
  bucket = aws_s3_bucket.state.id

  rule {
    id     = "abort-incomplete-multipart-uploads"
    status = "Enabled"
    filter {}
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  rule {
    id     = "expire-image-build-bundles"
    status = "Enabled"
    filter {
      prefix = "image-builds/"
    }
    expiration {
      days = 30
    }
  }

  # Only expire objects explicitly marked for cleanup so active persistent archives
  # referenced by SQLite (archives/*) are never deleted while still resumable.
  rule {
    id     = "expire-marked-cleanup-objects"
    status = "Enabled"
    filter {
      tag {
        key   = "airlock-cleanup"
        value = "true"
      }
    }
    expiration {
      days = var.cleanup_retention_days
    }
  }
}

# IAM role assumed by AWS Lambda MicroVMs while building images from S3 artifacts.
resource "aws_iam_role" "microvm_build" {
  name               = "${var.name_prefix}-microvm-build-role"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = {
        StringEquals = {
          "aws:SourceAccount" = data.aws_caller_identity.current.account_id
        }
      }
    }]
  })
}

resource "aws_iam_role_policy" "microvm_build_s3" {
  name   = "read-build-artifacts"
  role   = aws_iam_role.microvm_build.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:ListBucket"]
        Resource = [aws_s3_bucket.state.arn, "${aws_s3_bucket.state.arn}/image-builds/*"]
      },
      {
        Effect   = "Allow"
        Action   = ["kms:Decrypt"]
        Resource = [aws_kms_key.state.arn]
      }
    ]
  })
}

# Minimal execution role attached to running MicroVMs (least privilege: no broad S3 access;
# snapshots use presigned URLs and S3 Files mounts use per-mount STS session policies).
resource "aws_iam_role" "microvm_execution" {
  name               = "${var.name_prefix}-microvm-exec-role"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = {
        StringEquals = {
          "aws:SourceAccount" = data.aws_caller_identity.current.account_id
        }
      }
    }]
  })
}

# Role assumed ONLY by the Airlock Control Plane role with inline down-scoped STS Session Policies
# for per-sandbox Amazon S3 Files mounts (over S3 Files Endpoints or VPC mount targets).
resource "aws_iam_role" "s3_mount" {
  name                 = "${var.name_prefix}-s3files-mount-role"
  max_session_duration = 28800 # Upper bound; role-chained STS calls default to 3600s.
  assume_role_policy   = jsonencode({
    Version   = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = var.control_plane_role_arn }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "s3_mount_filesystems" {
  count  = length(var.allowed_s3files_arns) > 0 ? 1 : 0
  name   = "allowed-s3files-filesystems"
  role   = aws_iam_role.s3_mount.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = [
          "s3files:ClientMount",
          "s3files:ClientWrite",
          "s3files-endpoint:*"
        ]
        Resource = var.allowed_s3files_arns
      }
    ]
  })
}

output "state_bucket" {
  value = aws_s3_bucket.state.bucket
}

output "state_kms_key_arn" {
  value = aws_kms_key.state.arn
}

output "build_role_arn" {
  value = aws_iam_role.microvm_build.arn
}

output "execution_role_arn" {
  value = aws_iam_role.microvm_execution.arn
}

output "s3_mount_role_arn" {
  value = aws_iam_role.s3_mount.arn
}
