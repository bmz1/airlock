# Multi-stage build for the AWS Lambda MicroVM base sandbox image.
# Builds static airlockd and bakes it into Amazon Linux 2023 alongside git,
# amazon-efs-utils (Amazon S3 Files / S3 Files Endpoints), setpriv, nftables,
# Python 3, and Node.js.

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
      amazon-efs-utils \
      util-linux \
      nftables \
      shadow-utils && \
    dnf clean all

# Create unprivileged sandbox user (uid=1000) used for all user-submitted commands.
# Keep /mnt/s3 owned by root:root (0755) so uid=1000 processes cannot plant symlinks
# to redirect root-executed Amazon S3 Files mounts.
RUN useradd -m -u 1000 -s /bin/bash sandbox && \
    mkdir -p /workspace /mnt/s3 && \
    chown -R sandbox:sandbox /workspace && \
    chown root:root /mnt/s3 && \
    chmod 0755 /mnt/s3

# Strip all setuid/setgid bits (e.g. su, gpasswd, mount) so uid=1000 processes
# cannot escalate privileges; airlockd runs mount/umount directly as uid=0.
RUN find / -xdev -perm /6000 -type f -exec chmod a-s {} +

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
