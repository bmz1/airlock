# Multi-stage build for the AWS Lambda MicroVM base sandbox image.
# Build static airlockd binary and bake into Amazon Linux 2023 alongside git,
# verified Mountpoint for Amazon S3 (mount-s3), setpriv (util-linux), nftables, Python 3, and Node.js.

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
      gnupg2 \
      python3 \
      python3-pip \
      nodejs \
      npm \
      fuse3 \
      util-linux \
      nftables \
      shadow-utils && \
    dnf clean all

# Install a pinned, GPG-verified release of Mountpoint for Amazon S3.
ARG TARGETARCH=amd64
ARG MOUNT_S3_VERSION=1.14.1
ARG MOUNT_S3_SHA256=""
RUN ARCH_RPM=$([ "${TARGETARCH}" = "arm64" ] && echo "arm64" || echo "x86_64") && \
    BASE_URL="https://s3.amazonaws.com/mountpoint-s3-release" && \
    RPM_URL="${BASE_URL}/${MOUNT_S3_VERSION}/${ARCH_RPM}/mount-s3-${MOUNT_S3_VERSION}-${ARCH_RPM}.rpm" && \
    curl -fsSL "${BASE_URL}/public_keys/KEYS" -o /tmp/mount-s3.KEYS && \
    curl -fsSL "${RPM_URL}" -o /tmp/mount-s3.rpm && \
    curl -fsSL "${RPM_URL}.asc" -o /tmp/mount-s3.rpm.asc && \
    gpg --batch --import /tmp/mount-s3.KEYS && \
    gpg --batch --verify /tmp/mount-s3.rpm.asc /tmp/mount-s3.rpm && \
    if [ -n "${MOUNT_S3_SHA256}" ]; then echo "${MOUNT_S3_SHA256}  /tmp/mount-s3.rpm" | sha256sum -c -; fi && \
    dnf install -y /tmp/mount-s3.rpm && \
    rm -rf /tmp/mount-s3.rpm /tmp/mount-s3.rpm.asc /tmp/mount-s3.KEYS /root/.gnupg && \
    echo "user_allow_other" >> /etc/fuse.conf

# Create unprivileged sandbox user (uid=1000) used for all user-submitted commands.
RUN useradd -m -u 1000 -s /bin/bash sandbox && \
    mkdir -p /workspace /mnt/s3 && \
    chown -R sandbox:sandbox /workspace /mnt/s3

# Strip all setuid/setgid bits (e.g. fusermount3, su, gpasswd) so uid=1000 processes
# cannot escalate privileges; airlockd runs mount-s3 and fusermount3 directly as uid=0.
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
