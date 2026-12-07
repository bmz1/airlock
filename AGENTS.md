# AGENTS.md

Instructions for coding agents working in `github.com/bmz1/airlock`.

## Project Overview

Airlock is a Go (`go 1.27.3`) Vercel-inspired Sandbox REST API and Streamable HTTP MCP server backed by **AWS Lambda MicroVMs (June 2026)**, with an in-process local provider for fast development and testing.

Three binaries are built from this module:
- `cmd/airlock-server` — Control plane (REST `/v2/*`, Streamable HTTP MCP `/mcp`, preview port reverse proxy, background reaper, SQLite WAL store).
- `cmd/airlockd` — Static Linux guest daemon (`CGO_ENABLED=0`) baked into Lambda MicroVM images (`:8080` data plane, `:9000` AWS lifecycle hooks).
- `cmd/airlock` — Lightweight CLI client for `airlock-server`.

## Essential Commands

```bash
go vet ./...                 # Static analysis
go test -race ./...          # Full unit, synctest, and end-to-end REST/MCP suite
make build                   # Build airlock-server, airlockd, airlock into bin/
make build-linux-daemon      # Cross-compile static Linux amd64 airlockd (verify after guest changes)
make run-local               # Run control plane locally on :8088 with AIRLOCK_PROVIDER=local
```

Always run `go vet ./... && go test -race ./...` after code changes. When modifying `cmd/airlockd` or `internal/guest`, also verify `make build-linux-daemon`.

## Architecture & Package Boundaries

```text
internal/protocol   Wire types shared between airlock-server and airlockd
internal/guest      In-MicroVM daemon: ProcessManager, os.Root FSManager, MountManager, SnapshotManager
internal/store      SQLite (WAL) persistence for sandboxes & snapshots
internal/provider   Provider interface + AWSMicroVMProvider (aws-sdk-go-v2/service/lambdamicrovms) + LocalProvider
internal/core       SandboxService — single source of truth shared by REST, MCP, Proxy, and Reaper
internal/api        REST handlers (stdlib http.ServeMux) and shared RequireBearer middleware
internal/mcpserver  Streamable HTTP MCP server (10 tools, Stateless: true)
internal/proxy      Preview port ReverseProxy ({port}-{id}.{domain} and /preview/{id}/{port}/*)
internal/reaper     Idle auto-suspend and pre-8h AWS rollover archival
```

- **Keep business logic in `internal/core/SandboxService`**: REST (`internal/api`) and MCP (`internal/mcpserver`) are thin adapters; do not duplicate lifecycle, auth, or validation logic in transport layers.
- **Keep `internal/provider` cleanly abstracted**: `core` must never type-assert concrete providers (use `Provider` methods such as `PreviewEndpoint` and `DeleteSnapshotObject`).
- **Never import `net/http/httptest` in non-test code**: `LocalProvider` is compiled into `airlock-server` and must use `net.Listen` + `http.Server`.

## Non-Negotiable Security & Concurrency Invariants

1. **Workspace confinement (`os.Root`)**: All filesystem reads/writes, `mkdir`, `list`, tar extraction, `exec` directory prep, and snapshot uploads/restores in `internal/guest` must operate through `os.OpenRoot(workspaceDir)` with decompressed-stream and size/entry caps intact, chowning created files/dirs to `sandboxUser` when running as root. Never revert to unchecked `filepath.Join` or host-absolute paths.
2. **Fail-closed privilege drop, auth, & guest isolation**:
   - `internal/guest/proc_linux.go` must fail closed if running as `uid=0` without `setpriv` (`--no-new-privs`, `--bounding-set=-all`, `--inh-caps=-all`, `--clear-groups`) and `env`, must pass ONLY a hardcoded minimal root env to `setpriv` (never user env vars like `LD_PRELOAD`), and must apply user env via `env -i` only after privilege drop.
   - `internal/guest/server.go` must reject data-plane requests when `daemonSecret == ""` and seal `/aws/lambda-microvms/runtime/v1/run` after first initialization (`409 Conflict`).
   - `cmd/airlockd` must install the `nftables`/`iptables` local-address (`fib daddr type local`) `skuid` guard blocking `sandbox` UID access to local `:8080` and `:9000`.
   - `internal/api/router.go` (`RequireAuth`/`RequireBearer`) must fail closed when no API key or tenant key is configured (unless `AllowUnauthenticated` is explicitly set), and enforce `HostAndOriginGuard` (`http.CrossOriginProtection` + `Host` allowlist).
   - `internal/core/service.go` must enforce `AllowedImages` (defaulting fail-closed to `[DefaultImage]`) before launching or rehydrating any MicroVM, reserve `MaxActiveSandboxes` atomically on both `CreateSandbox` and `rehydrateArchivedLocked`, persist `ArchiveS3Key` before terminating VMs, and retain `ProviderID`/`ArchiveS3Key` on failed cleanup so retries can finish cleanly.
   - `internal/provider/aws_microvm.go` must fail closed when `AIRLOCK_ALLOWED_S3FILES_IDS` is empty, validate `fs-*` / `fsap-*` / subpath / region against mount-option injection, and scope STS session policies to the exact Amazon S3 Files ARN (`s3files:ClientMount` + `s3files-endpoint:*`, adding `s3files:ClientWrite` only for `rw`).
   - `internal/guest/mount.go` must prepare and verify mountpoints via `os.OpenRoot(baseMountDir)` under root-owned `/mnt/s3` (`0755 root:root`).
3. **Port & preview isolation**: Never allow port `9000` (AWS lifecycle hooks) in `CreateMicrovmAuthToken` or user-declared `ports`, never allow port `8080` in user-declared `ports`, verify `slices.Contains(sb.Ports, port)` before waking suspended VMs in `PreviewTarget`, and always strip `Authorization`, `Proxy-Authorization`, `Cookie`, and `X-Airlock-Secret` headers in `PreviewProxy`.
4. **Subprocess & credential safety**:
   - Always reject leading `-` arguments and pass `--` before positional args in `mount`/`umount`.
   - Never pass `AIRLOCK_*` or AWS STS env vars to user child processes (`buildSanitizedEnv`).
   - Keep `newSSRFSafeHTTPClient()` (`IsRestrictedIP`) blocking all non-global-unicast/special-purpose CIDRs (including `0.0.0.0/8`, `100.64.0.0/10`, and NAT64 `64:ff9b::/96`).
5. **Lifecycle, tenancy, & streaming safety**:
   - Acquire striped `lockSandbox(id)` around state transitions (`Suspend`, `Resume`, `Archive`, `Terminate`, `rehydrateArchivedLocked`, `MountS3`, `UnmountS3`).
   - Enforce `TenantFromContext` ownership via `getSandboxForTenant`/`getSnapshotForTenant`, clean up superseded/terminated `ArchiveS3Key` blobs, and bound `streamPipe` reads with `ReadSlice('\n')`.
   - Use atomic `store.TouchActivity` rather than writing back a stale `Sandbox` struct.
   - Use `context.WithoutCancel` with a bounded timeout for AWS rollback/cleanup calls.
   - Keep `daemonClient.rpcClient` (bounded timeout) separate from `daemonClient.streamClient` (unbounded body duration for `/logs` and tar streams).
   - Stream workspace snapshots via `os.CreateTemp`, never an in-memory `bytes.Buffer`.

## Go & Dependency Conventions

- The module floor is **`go 1.27.3`**.
- **Prefer the Go standard library**:
  - Use `net/http.ServeMux` (`r.PathValue`), `os.Root`, `errors.AsType`, `errors.Is(err, fs.ErrNotExist)`, `sync.WaitGroup.Go`, `new(expr)`, `slices`/`maps`/`cmp.Or`, `strings.CutPrefix`, `crypto/rand.Text()`, and `signal.NotifyContext`.
  - Do **not** add third-party HTTP routers (`chi`, `gin`, etc.) or UUID libraries.
- **MCP SDK constraints**:
  - Streamable HTTP only (`mcp.NewStreamableHTTPHandler` with `Stateless: true` and `PropagateRequestCancellation: true`).
  - Structs used as `mcp.AddTool` inputs or outputs must have JSON-Schema-compatible types (specifically `map[string]T`, never `map[int]T`).
  - Keep tool output bounded using UTF-8-safe `truncateTail`.
- **Logging & errors**:
  - Inject `*slog.Logger` into constructors; fall back to `slog.New(slog.DiscardHandler)`, never `slog.Default()`.
  - Wrap domain errors with `core.ErrInvalidInput`, `core.ErrForbidden`, `core.ErrConflict`, or `store.ErrNotFound`; log unexpected errors server-side and return generic `500 internal server error` to HTTP clients.

## Testing Guidelines

- Add focused unit tests alongside modified `internal/*` packages.
- Use `testing/synctest` for time-based tests (see `internal/reaper/reaper_test.go`) instead of real sleeps.
- Use `t.Context()`, `t.Cleanup(...)`, and `srv.Client()` in tests; never rely on `http.DefaultClient` or listen-close-rebind port tricks.
- Keep `internal/api/integration_test.go` passing end-to-end across REST, snapshots, archive/rehydration, preview proxy, Bearer auth, SSRF rejection, and Streamable HTTP MCP under `-race`.
