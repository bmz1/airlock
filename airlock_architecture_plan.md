# Airlock — AWS Lambda MicroVM Sandbox API & MCP Architecture Plan

> [!NOTE]
> Workspace target: `/Users/bmz/development/airlock`  
> Design goal: Build a production-grade, Vercel-inspired Sandbox API and MCP server in Go backed by **AWS Lambda MicroVMs** (announced June 2026), supporting isolated code execution, S3 filesystem mounting, Git repo cloning, port previews, snapshots, and full lifecycle management.

---

## 1. Research Synthesis

### 1.1 AWS Lambda MicroVMs (June 2026)

On **June 22, 2026**, AWS launched **Lambda MicroVMs** — a dedicated Firecracker-backed serverless compute primitive for stateful, hardware-isolated sandboxes (distinct from stateless Lambda Functions).

| Capability | Details & Constraints |
| :--- | :--- |
| **Go SDK Package** | `github.com/aws/aws-sdk-go-v2/service/lambdamicrovms` |
| **Image & Snapshot Build** | `CreateMicrovmImage` builds from a `Dockerfile` + S3 code artifact (base images e.g. `al2023-1`), runs build hooks, and stores a Firecracker memory+disk snapshot for near-instant restores. |
| **Lifecycle APIs** | `RunMicrovm`, `SuspendMicrovm`, `ResumeMicrovm`, `TerminateMicrovm`, `GetMicrovm`, `ListMicrovms` |
| **Auth & Data Plane** | Management plane uses SigV4. Runtime data plane uses a dedicated HTTPS endpoint (supporting HTTP/2, gRPC, WebSockets, SSE) authenticated via **JWE tokens** (`CreateMicrovmAuthToken` -> `x-aws-proxy-auth` header) and routed to internal ports via `x-aws-proxy-port`. Also supports `CreateMicrovmShellAuthToken` for interactive shells. |
| **Lifecycle Hooks** | HTTP `POST` callbacks to `/aws/lambda-microvms/runtime/v1/{ready,validate,run,suspend,resume,terminate}` on a dedicated internal hook port (e.g. `9000`, excluded from `allowedPorts` in client auth tokens). |
| **Compute & Autoscaling** | 2:1 memory-to-vCPU ratio (e.g. 2 GB / 1 vCPU baseline) with automatic vertical autoscaling up to 4x (e.g. 8 GB / 4 vCPU). |
| **Billing** | Per-second compute billing **only while `RUNNING`**. Zero compute cost while `SUSPENDED` (you pay only snapshot storage + suspend write / resume read I/O). |
| **Hard Constraint #1 — 8h Max Lifespan** | `maximumDurationInSeconds` is **hard-capped at 28,800s (8 hours)** combined across `RUNNING` and `SUSPENDED` states (non-adjustable). |
| **Hard Constraint #2 — No Runtime Image Forking** | AWS supports build-time snapshots (`CreateMicrovmImage`) and single-instance `Suspend`/`Resume`, but not arbitrary runtime-to-reusable-snapshot forking like Vercel's `sandbox.snapshot()`. |
| **Hard Constraint #3 — FUSE / OS Capabilities** | Kernel capabilities are restricted by default. Running FUSE (e.g. Mountpoint for S3) or custom mounts inside the guest requires `--additional-os-capabilities '["ALL"]'` at image creation time. |

### 1.2 Vercel Sandbox API (v2) — The UX Benchmark

Vercel's Sandbox API is widely considered the gold standard for developer ergonomics. Its key design principles:

1. **Dual-level model**: A **Sandbox** is a logical, named, persistent workspace; a **Session** is the live running microVM executing against it. Stopping a session preserves state so the next resume continues cleanly.
2. **Rich bootstrap `source` on create**:
   - `git`: `{ type: "git", url, revision, depth, username, password }`
   - `tarball`: `{ type: "tarball", url }`
   - `snapshot`: `{ type: "snapshot", snapshotId }`
3. **Clean REST surface** (`/v2/sandboxes` & `/v2/sandboxes/sessions/{sessionId}`):
   - **Commands**: `POST .../cmd` (`command`, `args`, `cwd`, `env`, `wait` vs `detached: true`), streaming logs, and `kill`.
   - **Filesystem**: `POST .../fs/write` (streams a `application/gzip` tarball extracted into `x-cwd`), `POST .../fs/read` (binary file stream), plus `mkdir`.
   - **Ports**: Expose up to 15 ports per sandbox, returning a live public preview URL via `sandbox.domain(port)`.
   - **Snapshots**: `sandbox.snapshot()` checkpoints the filesystem into a reusable `snapshotId` for instant branching/cloning.
   - **Network Policy**: Egress allowlist / `deny-all` plus header-injecting transforms (so API keys are injected at the egress boundary rather than placed inside the sandbox environment).

### 1.3 How Modal & Daytona Solve Storage, Git, and Agent UX

| Pattern | Modal | Daytona | Takeaway for Airlock |
| :--- | :--- | :--- | :--- |
| **Architecture** | Hosted control plane + gVisor/container runtime | Split Control Plane (API + Postgres + Redis) + Data Plane with an **in-sandbox Toolbox daemon** | Adopt Daytona's **Control Plane + in-MicroVM Go Daemon (`airlockd`)** pattern. |
| **S3 Mounting** | `modal.CloudBucketMount` (Mountpoint for S3 via FUSE) for datasets; `modal.Volume` for mutable state | S3-backed FUSE Volumes with subpath isolation mountable across multiple sandboxes | Combine **fast local workspace disk** with **explicit S3 mounts** (FUSE or AWS S3 Files) + **S3-backed workspace snapshots**. |
| **Git Cloning** | Executed inside sandbox (`exec`) or baked into image layers; cached mirrors for large repos | First-class **Git API** in the Toolbox daemon (clone, status, branch, commit, push, pull with server-side auth) | Expose both `source: { type: "git" }` at creation (Vercel UX) AND dedicated `/git/*` operations (Daytona UX) with ephemeral credentials. |
| **MCP Support** | Custom / third-party wrappers | Official MCP servers exposing sandbox creation, code exec, files, git, and preview URLs | Build **Streamable HTTP** MCP (with Go MCP SDK v2) as a first-class transport right alongside the REST API. |

---

## 2. Language & Tech Stack Recommendation

> [!TIP]
> **Verdict: Go is the optimal language for Airlock** — not just as a preference, but because the AWS Lambda MicroVM architecture specifically rewards Go's strengths.

### Why Go Beats Alternatives Here

| Criterion | Go (Recommended) | TypeScript / Node.js | Rust |
| :--- | :--- | :--- | :--- |
| **In-MicroVM Daemon (`airlockd`)** | Single static binary (`CGO_ENABLED=0`, ~12 MB), <5 ms start, zero runtime deps in guest images, minimal Firecracker snapshot size | Forces Node/Bun runtime into every MicroVM image (even Python/Rust sandboxes), heavier RSS & snapshot overhead | Tiny binary (~5 MB), fastest startup, but slower iteration for HTTP/tar/exec glue |
| **AWS Lambda MicroVMs SDK** | First-class `aws-sdk-go-v2/service/lambdamicrovms` | First-class `@aws-sdk/client-lambda-microvms` | Good (`aws-sdk-rust`), slightly trailing new service ergonomics |
| **MCP Server Support (2026)** | Official `github.com/modelcontextprotocol/go-sdk` (maintained with Google) with native Streamable HTTP (`Stateless: true` for spec `2026-07-28+`) | Official `@modelcontextprotocol/sdk` (also strong) | Community/official crates exist, less ergonomic for dynamic JSON schemas |
| **Reverse Proxy & Streaming** | Built-in `net/http/httputil.ReverseProxy`, native HTTP/2, SSE, WebSockets, PTY piping with low memory per stream | Higher memory per concurrent stream; proxying binary tarballs + WebSockets is clunkier | Great (`axum`/`hyper`), more boilerplate |
| **Ecosystem / SDK Parity** | Generate OpenAPI 3.1 directly from Go handlers (`huma`), then auto-generate thin TS/Python client SDKs | Native TS SDK sharing | OpenAPI generation possible, slower dev velocity |

### Recommended Stack

| Layer | Technology | Rationale |
| :--- | :--- | :--- |
| **Core Language** | **Go 1.24+** | Single monorepo producing `airlock-server` (Control Plane + MCP), `airlockd` (in-MicroVM guest daemon), and `airlock` (CLI). |
| **HTTP Router & OpenAPI** | `chi` + `huma/v2` (or pure `net/http` + `ogen`) | Type-safe REST handlers with auto-generated OpenAPI 3.1 spec (feeds TS/Python SDK generation and docs). |
| **MCP Server** | `github.com/modelcontextprotocol/go-sdk/mcp` | Official SDK; supports **Streamable HTTP** (`Stateless: true` on `/mcp`) for remote agents + **stdio** mode in CLI for local IDEs (Claude Desktop, Cursor, Antigravity). |
| **AWS Integration** | `aws-sdk-go-v2` (`lambdamicrovms`, `s3`, `sts`) | SigV4 control plane, JWE auth token caching, STS scoped session policies for per-sandbox S3 mounts. |
| **Metadata Store** | **PostgreSQL** (`pgx/v5` + `sqlc`) — with **SQLite** option for local/single-node dev | Stores sandboxes, sessions, snapshots, S3 mount configs, API keys, and audit logs. |
| **In-Guest PTY & Process Mgmt** | `creack/pty` + Linux `Setpgid` + privilege drop (`SysProcAttr.Credential`) | Reliable command cancellation (kill entire process tree), interactive terminal streaming, strict user isolation. |
| **Observability** | `log/slog` + OpenTelemetry | Correlates Control Plane requests, AWS MicroVM IDs, and in-guest command execution. |

---

## 3. High-Level System Architecture

```mermaid
flowchart TB
    subgraph Clients["Clients & AI Agents"]
        REST["REST Clients / TS & Go SDKs"]
        MCP["AI Agents (MCP Streamable HTTP / stdio)"]
        Browser["Browser / Preview URLs (*.preview.airlock.dev)"]
    end

    subgraph ControlPlane["Airlock Control Plane (Go: airlock-server)"]
        API["REST API (/v2/sandboxes, /snapshots)"]
        MCPSrv["MCP Server (/mcp)"]
        Proxy["Port Preview Reverse Proxy"]
        Core["SandboxService (Lifecycle, Auth, Billing Guard, 8h Rollover)"]
        DB[("PostgreSQL / SQLite")]
        TokenCache["JWE Token & STS Cred Manager"]
    end

    subgraph AWS["AWS Cloud"]
        LMV["AWS Lambda MicroVMs API (SigV4)"]
        S3Snap[("S3: Snapshots & Git Cache")]
        S3User[("S3: User Mounted Buckets / S3 Files")]
    end

    subgraph MicroVM["AWS Lambda MicroVM (Firecracker)"]
        Hooks["airlockd Hook Server (:9000)"]
        Daemon["airlockd Data Server (:8080, JWE Auth)"]
        FUSE["Mountpoint for S3 / S3 Files (/mnt/s3/*)"]
        UserProc["User Commands (uid=1000 sandbox, /workspace)"]
        AppPort["User App Servers (:3000, :5173, etc.)"]
    end

    REST --> API
    MCP --> MCPSrv
    Browser --> Proxy
    API --> Core
    MCPSrv --> Core
    Proxy --> TokenCache
    Core --> DB
    Core --> TokenCache
    Core --> LMV
    Core -- "HTTPS + x-aws-proxy-auth + x-aws-proxy-port:8080" --> Daemon
    Proxy -- "HTTPS + x-aws-proxy-auth + x-aws-proxy-port:{N}" --> AppPort
    LMV -- "POST /aws/lambda-microvms/runtime/v1/*" --> Hooks
    Daemon --> UserProc
    Daemon --> FUSE
    FUSE --> S3User
    Daemon -- "tar+zstd sync / git mirror" --> S3Snap
```

### How Request Routing Works (Zero Custom Load Balancers!)

AWS Lambda MicroVMs gives every running VM a dedicated HTTPS endpoint and routes to any internal port using the `x-aws-proxy-port` header:
1. **Control-plane -> `airlockd`**: Sends requests to `https://<microvm-endpoint>/...` with `x-aws-proxy-auth: <jwe>` and `x-aws-proxy-port: 8080`.
2. **Public Preview URLs** (Vercel's `sandbox.domain(3000)`): A request to `https://3000-<sandboxId>.preview.airlock.dev/foo` hits Airlock's reverse proxy, which validates permissions, fetches/caches a JWE token scoped **only** to the sandbox's declared `ports` (never `8080` or `9000`!), and forwards to `https://<microvm-endpoint>/foo` with `x-aws-proxy-port: 3000`. HTTP/2, WebSockets (HMR/Vite), and SSE work natively!

---

## 4. Solving the Hard Problems

### 4.1 Sandbox Lifecycle & Overcoming the 8-Hour AWS Cap

AWS Lambda MicroVMs hard-cap any single MicroVM instance at **8 hours** (`28,800s` combined running + suspended). To deliver Vercel-style **persistent sandboxes** that survive across days:

```mermaid
stateDiagram-v2
    [*] --> Creating: POST /v2/sandboxes
    Creating --> Running: RunMicrovm + /run hook + bootstrap source
    Running --> Suspended: Idle timeout or POST /suspend (AWS SuspendMicrovm, \$0 compute)
    Suspended --> Running: Traffic or POST /resume (AWS ResumeMicrovm, sub-second)
    Running --> Checkpointing: POST /snapshot OR nearing 8h AWS TTL
    Suspended --> Checkpointing: Resumed after 8h expiry / archival
    Checkpointing --> Archived: airlockd streams /workspace tar.zst to S3
    Archived --> Running: Rehydrate new MicroVM + restore /workspace from S3
    Running --> Terminated: DELETE /v2/sandboxes/{id}
    Suspended --> Terminated: DELETE /v2/sandboxes/{id}
    Archived --> Terminated: DELETE /v2/sandboxes/{id}
```

- **Fast path (< 8 hours)**: Use native AWS `SuspendMicrovm` / `ResumeMicrovm`. Memory, open processes, and disk stay hot with near-instant resume and **\$0 compute while suspended**.
- **Seamless 8-hour rollover**: A background reaper watches `created_at + 7h45m` (or intercepts `SUSPENDED` VMs nearing expiry). Before AWS terminates the MicroVM, `airlockd` flushes `/workspace` as a compressed zstd archive (or incremental delta) to S3 (`s3://<airlock-state>/workspaces/<sandboxId>/latest.tar.zst`). The sandbox transitions to `archived`. When the user or agent next interacts with that `sandboxId`, Airlock transparently boots a fresh MicroVM from the same base image and hydrates `/workspace` in seconds!
- **Explicit `snapshot()` (Vercel-style forking)**: Calls `airlockd` to stream `/workspace` (and optional package caches like `/home/sandbox/.cache`) to `s3://<airlock-state>/snapshots/<snapshotId>.tar.zst`, recording metadata in Postgres. Creating N new sandboxes with `source: { type: "snapshot", snapshotId }` streams and extracts that archive during `/run` in parallel.

### 4.2 S3 Filesystem Mounting Strategy

Because S3 object storage is **not** natively POSIX, picking the right mount strategy depends on the workload. Airlock should support **two pluggable mount modes** behind one clean API (`mounts: [{ type: "s3", bucket, prefix, path, mode }]`):

| Mode | Underlying Tech | Pros | Trade-offs | Best For |
| :--- | :--- | :--- | :--- | :--- |
| **Mode A: FUSE Mount (Default, Zero-VPC)** | **Mountpoint for Amazon S3** (`mount-s3`) invoked by `airlockd` (image built with `--additional-os-capabilities '["ALL"]'`) | No VPC/NAT Gateway tax; dynamic runtime mount/unmount; direct S3 HTTPS throughput; pennies per GB; per-sandbox STS prefix isolation | Not full POSIX (no random in-place edits or file locks); do not put `.git` or SQLite directly on it | Datasets, ML weights, documents, media, build artifacts, input/output folders (`/mnt/s3/...`) |
| **Mode B: Managed POSIX (Optional Enterprise/VPC)** | **Amazon S3 Files** (AWS April 2026 NFS v4.1/4.2 over S3) or **EFS** | True POSIX compliance (locks, random writes, SQLite, shared repos across sandboxes); no FUSE needed | Requires attaching MicroVMs to a VPC + VPC Endpoints/NAT for internet egress; higher storage cost for cached hot files | Multi-agent shared mutable workspaces, persistent DBs, huge shared monorepos |

**Recommended Default Workspace Layout inside every MicroVM:**
- `/workspace` — Fast local MicroVM disk (full POSIX for `git`, `npm`/`cargo`/`go build`, SQLite). Persisted to S3 on `snapshot()`, `archive`, and `/terminate`.
- `/mnt/s3/<alias>` — Dynamically mounted S3 buckets via `mount-s3` (read-only by default, optional `rw` for new file creation/uploads).

### 4.3 Secure, Fast Git Cloning

Following the best of Vercel (`source.type = "git"`) and Daytona (dedicated Git API):
1. **Zero Credential Leakage**: Never embed tokens in the remote URL (`https://token@github.com/...`), which writes secrets to `.git/config` and leaks via `ps`. Instead, `airlockd` spawns `git` with a short-lived Unix socket or in-memory `GIT_ASKPASS` helper (or `http.extraHeader` passed via ephemeral stdin/env that is scrubbed immediately after the command).
2. **Speed Optimization**:
   - Default to `--depth 1 --single-branch` unless `fullHistory: true` is requested.
   - **Optional S3 Mirror Cache**: For frequently cloned repos (e.g., an org's monorepo), cache a bare `git bundle` or tarred `.git` mirror in S3 so sandboxes pull from S3 over AWS backbone (multi-Gbps) and only run `git fetch` for the delta commits!
3. **Structured Git Operations**: Expose `git.clone`, `git.status`, `git.diff`, `git.branch`, `git.commit`, and `git.push` via `airlockd` so AI agents don't struggle with interactive git prompts or auth config.

### 4.4 Security & Multi-Tenant Isolation

Even though Firecracker provides strong VM-to-VM isolation, defense-in-depth inside the guest is critical (especially when `--additional-os-capabilities '["ALL"]'` is enabled for FUSE):

1. **Strict Privilege Separation**:
   - `airlockd` runs as `uid=0` (root), owns `/run/airlock`, AWS STS credentials, and executes `mount-s3`.
   - **Every user command** runs as `uid=1000` (`sandbox`) with **all Linux capabilities dropped** (`CAP_SYS_ADMIN`, `CAP_NET_ADMIN`, etc. stripped from effective/permitted/inheritable/bounding sets) and `PR_SET_NO_NEW_PRIVS` enabled.
   - User code cannot inspect `airlockd`'s `/proc/1/environ`, cannot remount FUSE, and cannot steal STS credentials.
2. **Port Isolation**:
   - Hook port `9000` is **never** included in any `CreateMicrovmAuthToken` `allowedPorts`.
   - Daemon port `8080` is accessible **only** by the Airlock Control Plane (JWE + internal HMAC/bearer secret), never exposed via preview URLs.
3. **Scoped STS Credentials**:
   - For every S3 mount, the Control Plane calls `sts:AssumeRole` with an **inline Session Policy** restricted exclusively to the requested `arn:aws:s3:::bucket/prefix/*` and read/write permissions (`GetObject`/`ListBucket` for `ro`, adding `PutObject` for `rw`). Credentials auto-refresh via `airlockd` on `/resume`.
4. **Egress `networkPolicy` (Phase 3)**:
   - Run a lightweight Go egress proxy inside `airlockd` (owned by root) + `nftables` redirect for `uid=1000` outbound HTTP/HTTPS traffic. Enforces `deny-all` or domain allowlists and injects secret headers (e.g. `Authorization: Bearer $OPENAI_API_KEY`) without exposing raw API keys to the sandbox.

---

## 5. API & MCP UX Design

Both interfaces share the **exact same Go `SandboxService` core** — zero duplicated business logic.

### 5.1 REST API (Vercel Sandbox v2-Inspired)

```text
# Sandbox Lifecycle
POST   /v2/sandboxes                              # Create (image, source: git|tarball|snapshot, mounts, ports, resources, timeout, networkPolicy)
GET    /v2/sandboxes                              # List sandboxes (filter by status, name, tags)
GET    /v2/sandboxes/{id}                         # Inspect sandbox + active session + preview URLs
DELETE /v2/sandboxes/{id}                         # Terminate sandbox & cleanup
POST   /v2/sandboxes/{id}/suspend                 # Suspend MicroVM ($0 compute)
POST   /v2/sandboxes/{id}/resume                  # Resume MicroVM (or rehydrate if archived >8h)
POST   /v2/sandboxes/{id}/extend-timeout          # Extend idle/max timeout

# Command Execution
POST   /v2/sandboxes/{id}/cmd                     # Run command (command, args, cwd, env, wait|detached, timeout)
GET    /v2/sandboxes/{id}/cmd/{cmdId}             # Get command status & exit code
GET    /v2/sandboxes/{id}/cmd/{cmdId}/logs        # Stream stdout/stderr (NDJSON / SSE)
POST   /v2/sandboxes/{id}/cmd/{cmdId}/kill        # Kill process group (SIGTERM -> SIGKILL)

# Filesystem
POST   /v2/sandboxes/{id}/fs/write                # Stream tar.gz extracted to x-cwd (Vercel-compatible)
POST   /v2/sandboxes/{id}/fs/read                 # Stream file bytes
POST   /v2/sandboxes/{id}/fs/mkdir                # Create directories
GET    /v2/sandboxes/{id}/fs/list                 # List directory entries (ergonomic addition)

# Git & S3 Mounts (Daytona/Modal-inspired extensions)
POST   /v2/sandboxes/{id}/git/clone               # Clone repo with control-plane-managed auth
GET    /v2/sandboxes/{id}/git/status              # Structured git status / branch / diff
POST   /v2/sandboxes/{id}/git/commit              # Stage & commit
POST   /v2/sandboxes/{id}/git/push                # Push with managed auth
POST   /v2/sandboxes/{id}/mounts                  # Dynamically mount S3 bucket/prefix
DELETE /v2/sandboxes/{id}/mounts/{alias}          # Unmount S3 path

# Snapshots
POST   /v2/sandboxes/{id}/snapshot                # Capture reusable workspace snapshot to S3
GET    /v2/snapshots                              # List snapshots
DELETE /v2/snapshots/{snapshotId}                 # Delete snapshot
```

### 5.2 MCP Server UX (Designed for AI Agents)

Exposed at `POST /mcp` (Streamable HTTP, `Stateless: true`) AND locally via `airlock mcp --stdio`.

> [!IMPORTANT]
> Keep the MCP tool surface **concise (11 tools)** with smart defaults (auto-resume on tool call, stdout/stderr truncation with tailing, automatic idle suspend) so AI agents use minimal context tokens and never leave orphaned VMs running.

| MCP Tool | Purpose | Agent-Friendly UX Details |
| :--- | :--- | :--- |
| `sandbox_create` | Provision a new sandbox | Accepts `image`, `git_url`/`revision`, `s3_mounts`, `ports`, `idle_timeout` (default 10m). Returns `sandbox_id` + preview URLs. |
| `sandbox_list` | List active/suspended sandboxes | Compact table of `id`, `name`, `status`, `image`, `uptime`, `ports`. |
| `sandbox_exec` | Run shell commands or code | Auto-resumes if suspended! Supports `detached: true` for servers, `timeout_sec`, `cwd`, `env`. Returns `cmd_id`, `exit_code`, and bounded `stdout`/`stderr` (saves full logs for `sandbox_exec_logs`). |
| `sandbox_exec_manage` | Check/tail logs or kill a detached command | Action: `logs` (with `tail_lines`) or `kill`. |
| `sandbox_read_file` | Read file contents (with optional line range) | Supports `start_line`/`end_line` so agents don't blow context on huge files. |
| `sandbox_write_file` | Write or patch files | Accepts UTF-8 text (no manual tar.gz needed for LLMs!) or batch array of `{path, content}`. |
| `sandbox_list_files` | List directory tree / glob | Depth-limited listing with file sizes. |
| `sandbox_git` | Clone, status, diff, commit, push | Single action-dispatched tool; credentials handled securely by Control Plane. |
| `sandbox_mount_s3` | Mount or unmount an S3 bucket/prefix | Validates bucket allowlist & scopes STS policy automatically. |
| `sandbox_snapshot` | Checkpoint workspace into a `snapshot_id` | Enables agents to branch/backtrack safely before risky refactors. |
| `sandbox_lifecycle` | `suspend`, `resume`, `terminate`, or `get_port_url` | Keeps lifecycle management in one clean tool. |

**MCP Resources**:
- `airlock://sandboxes` — live list of sandboxes
- `airlock://sandboxes/{id}/logs/{cmdId}` — full untruncated command output

---

## 6. Proposed Monorepo Layout (`/Users/bmz/development/airlock`)

```text
airlock/
├── cmd/
│   ├── airlock-server/       # Control Plane (REST API + MCP Streamable HTTP + Port Proxy)
│   ├── airlockd/             # In-MicroVM Guest Daemon (static Linux binary, :8080 + :9000)
│   └── airlock/              # CLI (sandbox mgmt, image builder, local stdio MCP bridge)
├── internal/
│   ├── core/                 # Domain models & SandboxService (shared by REST + MCP)
│   ├── aws/                  # Lambda MicroVMs client, JWE token cache, STS session scoper, S3 store
│   ├── store/                # Postgres + SQLite repository layer (sqlc)
│   ├── api/                  # Vercel v2-compatible REST handlers + OpenAPI spec (huma/chi)
│   ├── mcp/                  # Official go-sdk MCP server tool & resource registrations
│   ├── proxy/                # Preview port reverse proxy (*.preview.<domain> -> x-aws-proxy-port)
│   ├── guest/                # airlockd internals: lifecycle hooks, exec/PTY, fs, git, mount-s3, snapshotter
│   └── reaper/               # Idle auto-suspend, 8h rollover archiver, orphan cleanup
├── images/
│   ├── base-al2023/          # Dockerfile baking airlockd, git, mount-s3, node, python, go
│   └── build.sh              # Packages artifact to S3 & invokes CreateMicrovmImage
├── sdk/
│   └── typescript/           # Thin Vercel-compatible TS client generated from OpenAPI (Phase 4)
├── deploy/
│   └── terraform/            # IAM roles (BuildRole, ExecutionRole), S3 state bucket, optional VPC/S3 Files
├── go.mod
└── Makefile
```

---

## 7. Phased Implementation Roadmap

### Phase 1 — Guest Daemon (`airlockd`) & Base Image (Week 1)
- Build static Go binary `airlockd` with:
  - Hook server on `:9000` handling `/aws/lambda-microvms/runtime/v1/{ready,validate,run,suspend,resume,terminate}`.
  - Data server on `:8080` implementing `exec` (blocking + detached + streaming NDJSON logs + process-group kill), `fs/write` (tar.gz extract), `fs/read`, `fs/list`, `fs/mkdir`.
  - Non-root `sandbox` (`uid=1000`) privilege dropping for all user commands.
- Create `images/base-al2023/Dockerfile` (Amazon Linux 2023 + `airlockd` + `git` + `mount-s3` + Python/Node) and Terraform/CLI scripts to build & publish the MicroVM image with `--additional-os-capabilities '["ALL"]'`.
- Smoke-test directly against AWS Lambda MicroVMs (or local Docker dev mode for fast iteration without AWS round-trips!).

### Phase 2 — Control Plane & Vercel-Style REST API (Week 2)
- Implement `internal/aws` wrapper around `aws-sdk-go-v2/service/lambdamicrovms` (including JWE token caching & refresh) and a **Local Docker Provider** implementing the same `Provider` interface so you can develop/test end-to-end locally on macOS!
- Build `SandboxService` + SQLite/Postgres persistence.
- Expose `/v2/sandboxes` REST endpoints (create, get, list, delete, suspend, resume, cmd, logs, fs/read, fs/write).
- Build the Preview Port Reverse Proxy routing `x-aws-proxy-port`.

### Phase 3 — S3 Mounts, Secure Git, Snapshots & 8h Rollover (Week 3)
- Add STS scoped session token generation + `mount-s3` lifecycle inside `airlockd` (auto-mount on `/run`, flush/unmount cleanly on `/suspend`, remount with refreshed creds on `/resume`).
- Add `source: { type: "git" | "tarball" | "snapshot" }` bootstrap and `/git/*` endpoints with ephemeral credential injection.
- Add S3-backed `snapshot()` (`tar + zstd` streaming) and the background **Reaper** for idle auto-suspend + seamless 8-hour rollover archival/rehydration.

### Phase 4 — MCP Server, CLI, & Network Policy (Week 4)
- Register the 11 MCP tools & resources using `github.com/modelcontextprotocol/go-sdk`, serving both Streamable HTTP (`/mcp`) and local `airlock mcp --stdio`.
- Build `airlock` CLI (`airlock create`, `airlock exec`, `airlock ssh`, `airlock suspend`, `airlock mcp`).
- Add optional `networkPolicy` egress allowlist + secret-injecting proxy inside `airlockd` and optional Amazon S3 Files (VPC) mount driver.
- Generate OpenAPI 3.1 spec + thin TypeScript SDK matching `@vercel/sandbox` ergonomics.

---

## 8. Key Decisions Needed Before Coding

1. **Deployment target for `airlock-server`**: Single binary on ECS/EC2/Fly/home server, or serverless (with Postgres/Neon/RDS)?
2. **S3 Mounting default**: Start with **Mode A (`mount-s3` FUSE, no VPC required)** and add **Mode B (Amazon S3 Files over VPC)** as an optional driver, or do you strictly need full POSIX on the S3 mount from Day 1?
3. **Local dev backend**: Should we include a **Local Docker provider** alongside AWS Lambda MicroVMs behind the same Go interface so you can test the entire API + MCP locally on macOS without paying AWS build/run latency on every edit?
4. **Vercel SDK compatibility**: Do you want strict wire-compatibility with `@vercel/sandbox` (so existing Vercel SDK clients work by swapping the base URL) or a clean Vercel-*inspired* API that adds first-class `mounts` and `git` endpoints?
