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

variable "allowed_mount_bucket_arns" {
  description = "S3 bucket ARNs that sandboxes are permitted to mount via scoped STS session policies."
  type        = list(string)
  default     = []
}

provider "aws" {
  region = var.region
}

data "aws_caller_identity" "current" {}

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

# IAM role assumed by AWS Lambda MicroVMs while building images from S3 artifacts.
resource "aws_iam_role" "microvm_build" {
  name = "${var.name_prefix}-microvm-build-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "microvm_build_s3" {
  name = "read-build-artifacts"
  role = aws_iam_role.microvm_build.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject", "s3:ListBucket"]
      Resource = [aws_s3_bucket.state.arn, "${aws_s3_bucket.state.arn}/*"]
    }]
  })
}

# Minimal execution role attached to running MicroVMs (least privilege: no broad S3 access;
# snapshots use presigned URLs and S3 mounts use per-mount STS session policies).
resource "aws_iam_role" "microvm_execution" {
  name = "${var.name_prefix}-microvm-exec-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

# Role assumed by the Airlock Control Plane with inline down-scoped STS Session Policies
# for per-sandbox mount-s3 FUSE mounts.
resource "aws_iam_role" "s3_mount" {
  name = "${var.name_prefix}-s3-mount-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "s3_mount_buckets" {
  count = length(var.allowed_mount_bucket_arns) > 0 ? 1 : 0
  name  = "allowed-mount-buckets"
  role  = aws_iam_role.s3_mount.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:ListBucket"]
        Resource = var.allowed_mount_bucket_arns
      },
      {
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:AbortMultipartUpload"]
        Resource = [for arn in var.allowed_mount_bucket_arns : "${arn}/*"]
      }
    ]
  })
}

output "state_bucket" {
  value = aws_s3_bucket.state.bucket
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
