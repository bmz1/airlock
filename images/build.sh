#!/usr/bin/env bash
set -euo pipefail

# Packages airlockd + Dockerfile into an S3 artifact and creates an AWS Lambda MicroVM image
# with --additional-os-capabilities '["ALL"]' so mount-s3 (FUSE) works inside the MicroVM.

REGION="${AWS_REGION:-us-east-1}"
IMAGE_NAME="${AIRLOCK_IMAGE_NAME:-airlock-base-al2023}"
ARTIFACT_BUCKET="${AIRLOCK_ARTIFACT_BUCKET:?set AIRLOCK_ARTIFACT_BUCKET}"
BUILD_ROLE_ARN="${AIRLOCK_BUILD_ROLE_ARN:?set AIRLOCK_BUILD_ROLE_ARN}"
BASE_IMAGE_ARN="${AIRLOCK_BASE_IMAGE_ARN:-arn:aws:lambda:${REGION}:aws:microvm-image:al2023-1}"

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "==> Packaging build context..."
cp "${ROOT_DIR}/images/base-al2023/Dockerfile" "${TMP_DIR}/Dockerfile"
cp "${ROOT_DIR}/go.mod" "${ROOT_DIR}/go.sum" "${TMP_DIR}/"
cp -R "${ROOT_DIR}/cmd" "${ROOT_DIR}/internal" "${TMP_DIR}/"

ARTIFACT_KEY="image-builds/${IMAGE_NAME}-$(date +%s).zip"
(cd "$TMP_DIR" && zip -qr "${TMP_DIR}/bundle.zip" .)

echo "==> Uploading bundle to s3://${ARTIFACT_BUCKET}/${ARTIFACT_KEY}..."
aws s3 cp "${TMP_DIR}/bundle.zip" "s3://${ARTIFACT_BUCKET}/${ARTIFACT_KEY}" --region "${REGION}"

echo "==> Creating AWS Lambda MicroVM image (${IMAGE_NAME})..."
aws lambda-microvms create-microvm-image \
  --region "${REGION}" \
  --name "${IMAGE_NAME}" \
  --base-image-arn "${BASE_IMAGE_ARN}" \
  --build-role-arn "${BUILD_ROLE_ARN}" \
  --code-artifact "uri=s3://${ARTIFACT_BUCKET}/${ARTIFACT_KEY}" \
  --additional-os-capabilities '["ALL"]'

echo "==> Build submitted. Monitor with: aws lambda-microvms list-microvm-image-builds --region ${REGION}"
