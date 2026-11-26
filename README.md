# Airlock

A Vercel Sandbox v2-inspired **Sandbox REST API** and **MCP Streamable HTTP Server** written in Go, backed by **AWS Lambda MicroVMs (June 2026)**.

## Features

- **AWS Lambda MicroVMs backend** (`aws-sdk-go-v2/service/lambdamicrovms`): Firecracker VM isolation, lifecycle hooks (`/ready`, `/validate`, `/run`, `/suspend`, `/resume`, `/terminate`), JWE token caching (`X-aws-proxy-auth`), and multi-port routing (`X-aws-proxy-port`).
- **Seamless 8-hour rollover & snapshots**: AWS Lambda MicroVMs hard-cap instance lifespan at 8 hours (`28,800s`). Airlock's background reaper archives `/workspace` (`tar + zstd` via presigned S3 URLs) before expiry and transparently rehydrates a fresh MicroVM on next use. Explicit `POST /v2/sandboxes/{id}/snapshot` enables Vercel-style branching.
- **In-MicroVM static Go daemon (`airlockd`)**: Zero-runtime-dependency Linux binary executing commands as unprivileged `sandbox` (`uid=1000`), streaming NDJSON logs, killing full process groups, reading/writing files (Vercel `tar.gz` or JSON), cloning Git repos via ephemeral `GIT_ASKPASS`, and managing `mount-s3` FUSE mounts.
- **S3 Filesystem Mounting**: Per-mount temporary STS credentials restricted with an inline IAM Session Policy to the exact `bucket/prefix` and `ro`/`rw` mode.
- **MCP Server (Streamable HTTP)**: Built with the official `github.com/modelcontextprotocol/go-sdk/mcp` (`Stateless: true`, MCP `2026-07-28+`) mounted at `POST /mcp`.
- **Local Dev Provider**: Run the complete Control Plane, REST API, Port Proxy, Git, Snapshots, and MCP locally with `AIRLOCK_PROVIDER=local` and zero AWS credentials.

## Quickstart (Local Dev)

```bash
make run-local
```

Create a sandbox and run code via CLI or REST:

```bash
go run ./cmd/airlock create --name demo
go run ./cmd/airlock exec <sandboxId> python3 -c "print(2 + 2)"
```

Connect any Streamable HTTP MCP client to:

```text
http://127.0.0.1:8088/mcp
```

## Production (AWS Lambda MicroVMs)

1. Provision IAM roles and the S3 state bucket:
   ```bash
   cd deploy/terraform && terraform init && terraform apply
   ```
2. Build & register the Lambda MicroVM base image (with `--additional-os-capabilities '["ALL"]'` for `mount-s3`):
   ```bash
   AIRLOCK_ARTIFACT_BUCKET=<state-bucket> \
   AIRLOCK_BUILD_ROLE_ARN=<build-role-arn> \
   bash images/build.sh
   ```
3. Run `airlock-server` with AWS backend:
   ```bash
   AIRLOCK_PROVIDER=aws \
   AIRLOCK_AWS_IMAGE=<image-arn> \
   AIRLOCK_AWS_EXECUTION_ROLE_ARN=<exec-role-arn> \
   AIRLOCK_MOUNT_ROLE_ARN=<s3-mount-role-arn> \
   AIRLOCK_SNAPSHOT_BUCKET=<state-bucket> \
   AIRLOCK_PREVIEW_DOMAIN=preview.example.com \
   AIRLOCK_API_KEY=<secret> \
   ./bin/airlock-server
   ```
