# Multi-stage build for the AWS Lambda MicroVM base sandbox image.
# Build static airlockd binary and bake into Amazon Linux 2023 alongside git,
# Mountpoint for Amazon S3 (mount-s3), Python 3, and Node.js.

FROM golang:1.27 AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG TARGETARCH=amd64
RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/airlockd ./cmd/airlockd

FROM public.ecr.aws/amazonlinux/amazonlinux:2023

RUN dnf update -y && \
    dnf install -y --allowerasing \
      git \
      tar \
      gzip \
      zstd \
      curl \
      ca-certificates \
      python3 \
      python3-pip \
      nodejs \
      npm \
      fuse3 \
      shadow-utils && \
    dnf clean all

# Install Mountpoint for Amazon S3 for FUSE-based S3 mounts inside the MicroVM.
ARG TARGETARCH=amd64
RUN ARCH_RPM=$([ "${TARGETARCH}" = "arm64" ] && echo "arm64" || echo "x86_64") && \
    curl -fsSL "https://s3.amazonaws.com/mountpoint-s3-release/latest/${ARCH_RPM}/mount-s3.rpm" -o /tmp/mount-s3.rpm && \
    dnf install -y /tmp/mount-s3.rpm && \
    rm -f /tmp/mount-s3.rpm && \
    echo "user_allow_other" >> /etc/fuse.conf

# Create unprivileged sandbox user (uid=1000) used for all user-submitted commands.
RUN useradd -m -u 1000 -s /bin/bash sandbox && \
    mkdir -p /workspace /mnt/s3 && \
    chown -R sandbox:sandbox /workspace /mnt/s3

COPY --from=builder /out/airlockd /usr/local/bin/airlockd
RUN chmod 0755 /usr/local/bin/airlockd

ENV AIRLOCK_DATA_ADDR=":8080" \
    AIRLOCK_HOOK_ADDR=":9000" \
    AIRLOCK_WORKSPACE="/workspace" \
    AIRLOCK_MOUNT_DIR="/mnt/s3" \
    AIRLOCK_SANDBOX_USER="sandbox"

# Port 8080: Control Plane -> airlockd API (authenticated via AWS JWE + X-Airlock-Secret)
# Port 9000: AWS Lambda MicroVM lifecycle hooks (excluded from client AuthTokens!)
EXPOSE 8080 9000

ENTRYPOINT ["/usr/local/bin/airlockd"]
