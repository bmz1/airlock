<div align="center">

# Airlock

**Vercel-inspired Sandbox REST API & Streamable HTTP MCP Server powered by AWS Lambda MicroVMs**

[![Go 1.27](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![AWS Lambda MicroVMs](https://img.shields.io/badge/AWS-Lambda%20MicroVMs-FF9900?logo=amazonaws&logoColor=white)](https://aws.amazon.com/lambda/)
[![MCP Streamable HTTP](https://img.shields.io/badge/MCP-Streamable%20HTTP-6B4FBB)](https://modelcontextprotocol.io/)
[![Zero External Routers](https://img.shields.io/badge/HTTP-stdlib%20ServeMux-2EA44F)](#architecture)

Isolated Firecracker microVMs for AI coding agents, untrusted code execution, ephemeral previews, S3 bucket mounts, and forkable workspace snapshots—shipped as two lean Go binaries with zero runtime bloat.

[Quickstart](#quickstart-30-seconds-locally) · [Architecture](#architecture) · [REST API](#rest-api) · [MCP Server](#mcp-server-streamable-http) · [AWS Deployment](#production-deployment-aws-lambda-microvms) · [Security Model](#security-model)

</div>

---

## Why Airlock?

**AWS Lambda MicroVMs** (launched June 2026) give you hardware-isolated Firecracker VMs with snapshot restores, per-second billing only while `RUNNING` ($0 compute while suspended), dedicated HTTPS endpoints, and multi-port routing. However, AWS exposes a low-level VM primitive—not a developer- or agent-ready sandbox platform.

**Airlock** layers the ergonomics of the **Vercel Sandbox v2 API**, **Modal's S3 mounts**, and **Daytona's in-sandbox toolbox + Git API** directly onto AWS Lambda MicroVMs:

| Capability | Raw AWS Lambda MicroVMs | With Airlock |
| :--- | :--- | :--- |
| **Code Execution** | Bring your own HTTP server on `:8080` | Static 8 MB Go daemon (`airlockd`) with blocking/detached commands, NDJSON log streaming, process-group kills, and `uid=1000` privilege drop |
| **8-Hour Lifetime Cap** | Hard-capped at 28,800s (`RUNNING` + `SUSPENDED`) | Automatic pre-expiry archival (`tar + zstd` to S3) and transparent rehydration onto a fresh MicroVM on next request |
| **Forkable Snapshots** | Build-time images + single-instance suspend/resume | `POST /v2/sandboxes/{id}/snapshot` checkpoints `/workspace` to S3 so new sandboxes fork instantly via `source.type="snapshot"` |
| **Filesystem & Git** | Manual DIY | Vercel-compatible `tar.gz` streaming writes, line-sliced reads, `os.Root` confinement, and structured Git ops with ephemeral `GIT_ASKPASS` |
| **S3 Mounting** | Manual FUSE setup & IAM scoping | Dynamic `mount-s3` FUSE mounts backed by per-mount inline STS Session Policies scoped to exact `bucket/prefix/` + `ro`/`rw` |
| **Port Previews** | JWE token + `X-aws-proxy-port` headers | Wildcard preview proxy (`https://3000-<id>.preview.example.com`) with SSE/HMR/WebSocket streaming |
| **AI Agent Integration** | None | First-class stateless **MCP Streamable HTTP** server (`POST /mcp`) exposing 11 typed tools |
| **Local Development** | Requires AWS image builds | Built-in `AIRLOCK_PROVIDER=local` exercises the exact `/aws/lambda-microvms/runtime/v1/*` lifecycle hooks locally with zero AWS credentials |

---

## Architecture

```mermaid
flowchart TB
    subgraph Clients["Clients & AI Agents"]
        REST["REST / CLI Clients"]
        MCP["AI Agents (MCP Streamable HTTP)"]
        Browser["Browser / Preview URLs"]
    end

    subgraph ControlPlane["airlock-server (Go Control Plane)"]
        API["REST API (/v2/sandboxes, /v2/snapshots)"]
        MCPSrv["MCP Server (/mcp, Stateless Streamable HTTP)"]
        Proxy["Preview Reverse Proxy"]
        Core["SandboxService (Per-Sandbox Locks, 8h Rollover, SSRF Guard)"]
        Reaper["Background Reaper (Idle Suspend & Archival)"]
        DB[("SQLite (WAL)")]
    end

    subgraph AWS["AWS Cloud"]
        LMV["AWS Lambda MicroVMs API (SigV4 + Singleflight JWE)"]
        STS["AWS STS (Inline Prefix-Scoped Session Policies)"]
        S3[("Amazon S3 (Snapshots, Rollover Archives & User Buckets)")]
    end

    subgraph MicroVM["AWS Lambda MicroVM (Firecracker)"]
        Hooks["airlockd Hook Server (:9000)"]
        Daemon["airlockd Data Server (:8080, X-Airlock-Secret)"]
        FS["os.Root Confined /workspace"]
        Mount["mount-s3 FUSE (/mnt/s3/*)"]
        Proc["User Processes (uid=1000 sandbox)"]
    end

    REST --> API
    MCP --> MCPSrv
    Browser --> Proxy
    API --> Core
    MCPSrv --> Core
    Proxy --> Core
    Reaper --> Core
    Core --> DB
    Core --> LMV
    Core --> STS
    Core -- "HTTPS + X-aws-proxy-auth + X-aws-proxy-port:8080" --> Daemon
    Proxy -- "HTTPS + X-aws-proxy-auth + X-aws-proxy-port:{N}" --> MicroVM
    LMV -- "POST /aws/lambda-microvms/runtime/v1/*" --> Hooks
    Daemon --> FS
    Daemon --> Mount
    Daemon --> Proc
    Mount --> S3
    Daemon -- "Presigned PUT/GET (tar+zstd)" --> S3
```

---

## Quickstart (30 Seconds Locally)

Requires **Go 1.27+**. No AWS account or Docker daemon needed to run locally.

### 1. Start the Control Plane (Local Provider)

```bash
git clone https://github.com/bmz1/airlock.git
cd airlock
make run-local
```

This starts `airlock-server` on `127.0.0.1:8088` with an auto-generated ephemeral dev Bearer token printed at startup (or pass `AIRLOCK_API_KEY` / `--insecure-dev`), exposing:
- **REST API**: `http://127.0.0.1:8088/v2/sandboxes`
- **MCP (Streamable HTTP)**: `http://127.0.0.1:8088/mcp`
- **Wildcard Preview Proxy**: `http://{port}-{sandboxId}.preview.airlock.local:8088/` (opt-in path proxy via `AIRLOCK_ENABLE_PATH_PREVIEW=true` and local loopback preview via `AIRLOCK_LOCAL_ALLOW_PREVIEW=true`)

### 2. Create a Sandbox & Run Code

Using the CLI:

```bash
go run ./cmd/airlock create --name demo
go run ./cmd/airlock exec <sandboxId> sh -c "uname -a && python3 -c 'print(6 * 7)'"
go run ./cmd/airlock snapshot <sandboxId>
go run ./cmd/airlock suspend <sandboxId>
go run ./cmd/airlock terminate <sandboxId>
```

Or via `curl`:

```bash
# Create a sandbox seeded directly from a Git repository
SANDBOX_ID=$(curl -s -X POST http://127.0.0.1:8088/v2/sandboxes \
  -H "Content-Type: application/json" \
  -d '{
    "name": "agent-workspace",
    "ports": [3000],
    "source": {
      "type": "git",
      "url": "https://github.com/bmz1/airlock.git",
      "depth": 1
    }
  }' | jq -r '.id')

# Write a file
curl -s -X POST "http://127.0.0.1:8088/v2/sandboxes/${SANDBOX_ID}/fs/write-json" \
  -H "Content-Type: application/json" \
  -d '{"files":[{"path":"hello.py","content":"print(\"hello from airlock\")\n"}]}'

# Execute synchronously
curl -s -X POST "http://127.0.0.1:8088/v2/sandboxes/${SANDBOX_ID}/cmd" \
  -H "Content-Type: application/json" \
  -d '{"command":"python3","args":["hello.py"],"wait":true}' | jq .

# Checkpoint to a reusable snapshot and fork a second sandbox from it
SNAP_ID=$(curl -s -X POST "http://127.0.0.1:8088/v2/sandboxes/${SANDBOX_ID}/snapshot" \
  -H "Content-Type: application/json" \
  -d '{"name":"clean-base"}' | jq -r '.id')

curl -s -X POST http://127.0.0.1:8088/v2/sandboxes \
  -H "Content-Type: application/json" \
  -d "{\"name\":\"fork-1\",\"source\":{\"type\":\"snapshot\",\"snapshotId\":\"${SNAP_ID}\"}}" | jq .
```

---

## REST API

All `/v2/*` endpoints accept `Authorization: Bearer <AIRLOCK_API_KEY>` when `AIRLOCK_API_KEY` is configured. Session-scoped routes are available under **both** `/v2/sandboxes/{id}/...` and Vercel's `/v2/sandboxes/sessions/{id}/...`.

### Sandbox Lifecycle

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `POST` | `/v2/sandboxes` | Create sandbox (`image`, `source`: `git` \| `tarball` \| `snapshot`, `mounts`, `ports`, `idleTimeoutSec`, `maxDurationSec`, `persistent`) |
| `GET` | `/v2/sandboxes` | List sandboxes (optional `?status=running\|suspended\|archived\|terminated`) |
| `GET` | `/v2/sandboxes/{id}` | Inspect sandbox metadata and computed `previewUrls` |
| `DELETE` | `/v2/sandboxes/{id}` | Terminate underlying MicroVM and mark sandbox terminated |
| `POST` | `/v2/sandboxes/{id}/suspend` | Suspend MicroVM via `SuspendMicrovm` ($0 compute billing) |
| `POST` | `/v2/sandboxes/{id}/resume` | Resume suspended MicroVM or rehydrate archived sandbox from S3 |
| `POST` | `/v2/sandboxes/{id}/archive` | Checkpoint `/workspace` to S3 and release MicroVM (8h rollover) |
| `POST` | `/v2/sandboxes/{id}/extend-timeout` | Update `idleTimeoutSec` and touch activity |

### Execution, Filesystem, Git, Mounts & Snapshots

| Category | Method & Path | Notes |
| :--- | :--- | :--- |
| **Exec** | `POST /v2/sandboxes/{id}/cmd` | `wait: true` (blocking) or `detached: true` (background server/job) |
| | `GET /v2/sandboxes/{id}/cmd/{cmdId}` | Status, exit code, stdout/stderr |
| | `GET /v2/sandboxes/{id}/cmd/{cmdId}/logs` | Live `application/x-ndjson` log stream |
| | `POST /v2/sandboxes/{id}/cmd/{cmdId}/kill` | Sends `SIGTERM` -> `SIGKILL` to entire process group |
| **Files** | `POST /v2/sandboxes/{id}/fs/write` | Vercel-compatible `application/gzip` tarball stream (+ `x-cwd` header) |
| | `POST /v2/sandboxes/{id}/fs/write-json` | Batch UTF-8 file writer (`{cwd, files: [{path, content, mode}]}`) |
| | `POST /v2/sandboxes/{id}/fs/read` | Stream file bytes or 1-indexed `{startLine, endLine}` slice |
| | `POST /v2/sandboxes/{id}/fs/mkdir` | Create directories inside `/workspace` |
| | `GET /v2/sandboxes/{id}/fs/list?path=...` | Sorted directory listing |
| **Git** | `POST /v2/sandboxes/{id}/git/clone` | Shallow clone by default (`depth: 1`), ephemeral `GIT_ASKPASS` auth |
| | `GET /v2/sandboxes/{id}/git/status` | Branch, HEAD, modified/added/deleted/renamed/unmerged/untracked |
| | `GET /v2/sandboxes/{id}/git/diff` | Unified diff |
| | `POST /v2/sandboxes/{id}/git/commit` | Stage selected paths (or `-A`) and commit |
| | `POST /v2/sandboxes/{id}/git/push` | Push using ephemeral `GIT_ASKPASS` credentials |
| **S3 Mounts** | `GET /v2/sandboxes/{id}/mounts` | List active `mount-s3` FUSE mounts |
| | `POST /v2/sandboxes/{id}/mounts` | Dynamically attach `{alias, bucket, prefix, mode: "ro"\|"rw", region}` |
| | `DELETE /v2/sandboxes/{id}/mounts/{alias}` | Cleanly unmount S3 path |
| **Snapshots** | `POST /v2/sandboxes/{id}/snapshot` | Stream `/workspace` (`tar+zstd`) to S3 and return reusable `snp_*` ID |
| | `GET /v2/snapshots` | List snapshots (also aliased at `GET /v2/sandboxes/snapshots`) |
| | `DELETE /v2/snapshots/{snapshotId}` | Delete both S3 blob and metadata record |

---

## MCP Server (Streamable HTTP)

Airlock embeds a stateless **Streamable HTTP** MCP server at `POST /mcp` built with the official [`github.com/modelcontextprotocol/go-sdk/mcp`](https://github.com/modelcontextprotocol/go-sdk) (`Stateless: true`, `PropagateRequestCancellation: true`, compliant with MCP spec `2026-07-28+`).

### Client Configuration

Point any Streamable HTTP-capable MCP host (Antigravity, Claude Desktop/Code, Cursor, custom agents) to:

```json
{
  "mcpServers": {
    "airlock": {
      "url": "http://127.0.0.1:8088/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_AIRLOCK_API_KEY"
      }
    }
  }
}
```

### Exposed Tools (11)

| Tool | Purpose |
| :--- | :--- |
| `sandbox_create` | Create a sandbox with optional `git_url`, `snapshot_id`, `ports`, `mounts`, and `idle_timeout_sec` |
| `sandbox_list` | List sandboxes filtered by status |
| `sandbox_exec` | Run blocking or `detached` commands (auto-resumes suspended/archived sandboxes; UTF-8-safe output capping) |
| `sandbox_exec_manage` | Check `status` or `kill` a detached command |
| `sandbox_read_file` | Read files or 1-indexed `start_line`..`end_line` slices |
| `sandbox_write_file` | Write one or more UTF-8 files |
| `sandbox_list_files` | List directory contents inside `/workspace` |
| `sandbox_git` | Structured `clone`, `status`, `diff`, `commit`, or `push` |
| `sandbox_mount_s3` | Dynamically `mount`, `unmount`, or `list` S3 buckets |
| `sandbox_snapshot` | `create`, `list`, or `delete` workspace snapshots |
| `sandbox_lifecycle` | `get`, `suspend`, `resume`, `archive`, or `terminate` |

---

## Production Deployment (AWS Lambda MicroVMs)

### 1. Provision AWS Infrastructure with Terraform

[`deploy/terraform/main.tf`](deploy/terraform/main.tf) creates:
- A private S3 state bucket for image build artifacts, snapshots, and 8-hour rollover archives
- `airlock-microvm-build-role` (read build bundles during `CreateMicrovmImage`)
- `airlock-microvm-exec-role` (minimal least-privilege runtime role)
- `airlock-s3-mount-role` (assumed by the control plane with inline prefix-scoped STS policies)

```bash
cd deploy/terraform
terraform init
terraform apply -var='region=us-east-1' \
  -var='control_plane_role_arn=arn:aws:iam::<account>:role/airlock-control-plane' \
  -var='allowed_mount_bucket_arns=["arn:aws:s3:::my-datasets-bucket"]'
```

### 2. Build & Register the Lambda MicroVM Base Image

[`images/build.sh`](images/build.sh) packages the multi-stage [`Dockerfile`](images/base-al2023/Dockerfile) (Amazon Linux 2023 + static `airlockd` + `git` + pinned, GPG-verified `mount-s3` + `setpriv` + `nftables` + Python 3 + Node.js + stripped setuid bits + unprivileged `sandbox` user), uploads it to S3, and calls `aws lambda-microvms create-microvm-image` with `--additional-os-capabilities '["SYS_ADMIN","NET_ADMIN"]'`:

```bash
AIRLOCK_ARTIFACT_BUCKET="$(terraform -chdir=deploy/terraform output -raw state_bucket)" \
AIRLOCK_BUILD_ROLE_ARN="$(terraform -chdir=deploy/terraform output -raw build_role_arn)" \
AWS_REGION=us-east-1 \
bash images/build.sh
```

### 3. Run `airlock-server` Against AWS

```bash
make build

AIRLOCK_PROVIDER=aws \
AWS_REGION=us-east-1 \
AIRLOCK_AWS_IMAGE="arn:aws:lambda:us-east-1:<account>:microvm-image:airlock-base-al2023" \
AIRLOCK_AWS_EXECUTION_ROLE_ARN="$(terraform -chdir=deploy/terraform output -raw execution_role_arn)" \
AIRLOCK_MOUNT_ROLE_ARN="$(terraform -chdir=deploy/terraform output -raw s3_mount_role_arn)" \
AIRLOCK_SNAPSHOT_BUCKET="$(terraform -chdir=deploy/terraform output -raw state_bucket)" \
AIRLOCK_ALLOWED_S3_BUCKETS="my-datasets-bucket" \
AIRLOCK_PREVIEW_DOMAIN="preview.example.com" \
AIRLOCK_PREVIEW_SCHEME="https" \
AIRLOCK_API_KEY="$(openssl rand -hex 32)" \
./bin/airlock-server
```

---

## Configuration Reference

### Control Plane (`airlock-server`)

| Variable | Default | Description |
| :--- | :--- | :--- |
| `AIRLOCK_PROVIDER` | `local` | Compute backend: `aws` (AWS Lambda MicroVMs) or `local` (in-process dev) |
| `AIRLOCK_ADDR` | `127.0.0.1:8088` | HTTP listen address for REST, `/mcp`, and preview proxy |
| `AIRLOCK_DB` | `./airlock.db` | SQLite database path (opened in WAL mode) |
| `AIRLOCK_API_KEY` | *(required in aws; ephemeral in local)* | Bearer token required for `/v2/*`, `/mcp`, and preview proxy (**fails closed**; use `--insecure-dev` to opt out locally) |
| `AIRLOCK_TENANT_KEYS` | *(empty)* | Optional comma-separated `token=tenantId` pairs for multi-tenant sandbox/snapshot isolation |
| `AIRLOCK_ALLOWED_HOSTS` | `localhost,127.0.0.1,::1` | Allowed `Host` header values for `/v2/*` and `/mcp` (DNS rebinding guard) |
| `AIRLOCK_ALLOWED_ORIGINS` | *(empty)* | Trusted browser `Origin` allowlist passed to stdlib `http.CrossOriginProtection` |
| `AIRLOCK_MAX_ACTIVE_SANDBOXES` | `0` *(unlimited)* | Optional fleet cap on active (`creating`/`running`/`suspended`) sandboxes |
| `AIRLOCK_PUBLIC_PREVIEW` | `false` | Set `true` to allow unauthenticated access to preview port URLs |
| `AIRLOCK_ENABLE_PATH_PREVIEW` | `false` | Opt-in to enable same-origin `/preview/{id}/{port}/*` route (disabled by default to prevent same-origin XSS) |
| `AIRLOCK_LOCAL_ALLOW_PREVIEW` | `false` | Opt-in to allow `LocalProvider` preview proxying to host `127.0.0.1` ports |
| `AIRLOCK_PREVIEW_DOMAIN` | `preview.airlock.local` | Base wildcard domain for `{port}-{sandboxId}.{domain}` |
| `AIRLOCK_PREVIEW_SCHEME` | `http` | URL scheme used in computed `previewUrls` (`http` or `https`) |
| `AIRLOCK_AWS_IMAGE` | `airlock-base-al2023` | Default AWS Lambda MicroVM image ARN or identifier |
| `AIRLOCK_AWS_EXECUTION_ROLE_ARN` | *(empty)* | IAM execution role assumed by running MicroVMs |
| `AIRLOCK_MOUNT_ROLE_ARN` | *(empty)* | IAM role assumed via STS with inline session policy for S3 mounts |
| `AIRLOCK_ALLOWED_S3_BUCKETS` | *(empty)* | Comma-separated bucket allowlist for S3 mounts (**fails closed** when empty; `AIRLOCK_SNAPSHOT_BUCKET` is always denied) |
| `AIRLOCK_SNAPSHOT_BUCKET` | *(empty)* | S3 bucket for presigned workspace snapshots and 8-hour rollover archives |
| `AIRLOCK_EGRESS_CONNECTORS` | *(empty)* | Optional comma-separated AWS MicroVM egress network connectors |
| `AIRLOCK_LOCAL_DIR` | *(temp dir)* | Workspace root directory when `AIRLOCK_PROVIDER=local` |

### Guest Daemon (`airlockd`)

| Variable | Default | Description |
| :--- | :--- | :--- |
| `AIRLOCK_DATA_ADDR` | `:8080` | Control plane data API port (authenticated via AWS JWE + `X-Airlock-Secret`) |
| `AIRLOCK_HOOK_ADDR` | `:9000` | AWS Lambda MicroVM lifecycle hook port (**never** granted in client auth tokens) |
| `AIRLOCK_WORKSPACE` | `/workspace` | Root directory enforced via `os.OpenRoot` |
| `AIRLOCK_MOUNT_DIR` | `/mnt/s3` | Base directory confining all `mount-s3` mountpoints |
| `AIRLOCK_SANDBOX_USER` | `sandbox` | Non-root user (`uid != 0`) for all user commands and Git operations |

---

## Security Model

Airlock is designed for executing untrusted and AI-generated code with defense-in-depth:

- **Hardware VM Boundary**: Every sandbox runs in its own Firecracker MicroVM via AWS Lambda MicroVMs.
- **Fail-Closed Privilege Drop & Capability Isolation**: `airlockd` runs as root solely for `mount-s3`, `nftables` guard setup, and lifecycle hooks; all user commands and Git processes run via `setpriv` dropping UID/GID/supplementary groups, clearing the capability bounding set (`--bounding-set=-all --inh-caps=-all`), and setting `PR_SET_NO_NEW_PRIVS` with all setuid/setgid bits stripped from the base image.
- **In-Guest Hook Sealing & Loopback Isolation**: `POST /aws/lambda-microvms/runtime/v1/run` is write-once (sealed with `409 Conflict` after initialization), and `airlockd` installs an `nftables`/`iptables` `skuid` egress rule blocking `uid=1000` processes from connecting to `:8080` or `:9000`.
- **Kernel-Enforced Path Confinement (`os.Root`)**: All filesystem reads/writes, `mkdir`, tar extraction, `exec`/`git` directory preparation, and snapshot uploads/restores operate through Go's `os.OpenRoot`, with decompressed-stream caps (`272 MiB` pre-tar, `20,000` entries, `64 MiB`/file, `256 MiB` extracted), symlink-escape rejection, and `sandbox`-owned writes.
- **Fail-Closed Control Plane & Preview Isolation**: `airlock-server` binds `127.0.0.1:8088` by default, fails closed without Bearer credentials, enforces stdlib `http.CrossOriginProtection` + `Host` allowlisting against DNS rebinding, strips `Authorization`/`Cookie`/`X-Airlock-Secret` before forwarding to preview ports, validates port exposure before waking suspended VMs, and supports multi-tenant `AIRLOCK_TENANT_KEYS` scoping.
- **Least-Privilege S3 & Snapshots**: S3 mounts require explicit bucket allowlisting (`AIRLOCK_ALLOWED_S3_BUCKETS`), explicitly deny `AIRLOCK_SNAPSHOT_BUCKET`, reject IAM wildcards/variables (`*`, `?`, `$`, `..`), enforce trailing-slash prefix policies (`arn:aws:s3:::bucket/prefix/*`), and encrypt state buckets with SSE-KMS + TLS-only bucket policies.
- **SSRF, Git Hook & Flag-Injection Defenses**: Tarball bootstrap URLs block all non-global-unicast and special-purpose CIDRs (including `0.0.0.0/8`, `100.64.0.0/10`, and NAT64 `64:ff9b::/96`); Git disables repository hooks/fsmonitor (`core.hooksPath=/dev/null`, `core.fsmonitor=false`) during operations and guards against leading `-` option injection.

---

## Repository Layout

```text
airlock/
├── cmd/
│   ├── airlock-server/       # Control plane: REST API, Streamable HTTP MCP, preview proxy, reaper
│   ├── airlockd/             # Static in-MicroVM guest daemon (:8080 data + :9000 AWS lifecycle hooks)
│   └── airlock/              # Terminal CLI client
├── internal/
│   ├── api/                  # Vercel v2-inspired REST handlers (stdlib http.ServeMux) + integration tests
│   ├── core/                 # Shared SandboxService, per-sandbox locks, SSRF guard, daemon HTTP clients
│   ├── guest/                # ProcessManager, os.Root FSManager, GitManager, MountManager, SnapshotManager
│   ├── mcpserver/            # Official Go MCP SDK Streamable HTTP server (11 tools)
│   ├── protocol/             # Wire contracts shared between control plane and airlockd
│   ├── provider/             # AWSMicroVMProvider (aws-sdk-go-v2/service/lambdamicrovms) & LocalProvider
│   ├── proxy/                # Wildcard & path preview ReverseProxy (SSE/HMR streaming)
│   ├── reaper/               # Idle auto-suspend & pre-8h rollover archiver (tested with testing/synctest)
│   └── store/                # Pure-Go SQLite persistence (WAL mode + atomic TouchActivity)
├── images/
│   ├── base-al2023/          # Multi-stage Amazon Linux 2023 Dockerfile with airlockd & mount-s3
│   └── build.sh              # Packages bundle to S3 and invokes create-microvm-image
├── deploy/terraform/         # IAM roles and S3 state bucket
├── airlock_architecture_plan.md
├── Makefile
└── go.mod
```

---

## Development & Testing

```bash
# Run all unit, synctest, and end-to-end integration tests with the race detector
make test

# Build local binaries (bin/airlock-server, bin/airlockd, bin/airlock)
make build

# Cross-compile the static Linux amd64 guest daemon (~7.8 MB) for AWS Lambda MicroVMs
make build-linux-daemon
```
