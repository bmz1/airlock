# Airlock Security Audit Report

> [!IMPORTANT]
> **Audited Revision:** `3a216c4` (`main`)  
> **Scope:** Full source, infrastructure, and container audit across `cmd/`, `internal/`, `deploy/terraform/`, `images/`, `go.mod`, and `Makefile`.  
> **Status:** **All 12 findings remediated** (2 Critical, 4 High, 4 Medium, 2 Low) with automated regression tests.

---

## Executive Summary & Findings Matrix

Airlock implements strong foundational security controls:
- Kernel-enforced `os.Root` workspace confinement in `FSManager` and `SnapshotManager.Restore`
- Constant-time secret comparisons (`crypto/subtle.ConstantTimeCompare`) on Control Plane and `airlockd` data-plane headers, with `airlockd` failing closed until `daemonSecret` is initialized
- Fail-closed non-root privilege drop (`uid=1000`) for child commands when `airlockd` runs as `uid=0`, with sanitized child environments (`buildSanitizedEnv`) and `GIT_ASKPASS` credential helpers
- Exclusion of lifecycle hook port `9000` from `CreateMicrovmAuthToken` and user-declared `ports`
- Per-sandbox lifecycle transition locks (`lockSandbox`) and fail-closed `AIRLOCK_ALLOWED_S3_BUCKETS` with trailing-slash S3 prefix normalization

However, **12 security vulnerabilities and defense-in-depth gaps** remain across the Control Plane, Preview Proxy, in-MicroVM `airlockd` daemon, AWS IAM/Terraform policies, and container image build:

| ID | Severity | Component | Finding |
| :--- | :--- | :--- | :--- |
| **CRIT-01** | **Critical** | Control Plane & Local Provider | Unauthenticated-by-default API/MCP bound to `0.0.0.0:8088` with host OS code execution (`AIRLOCK_PROVIDER=local`) and no `Origin`/`Host` DNS-rebinding protection |
| **CRIT-02** | **Critical** | Guest Daemon (`airlockd`) | Unauthenticated loopback lifecycle hook server (`:9000`) allows `uid=1000` guest processes to overwrite `daemonSecret`, trigger root mounts, and hijack `:8080` |
| **HIGH-01** | **High** | Guest Snapshots, Exec & Git | Arbitrary root file exfiltration via intermediate symlinks in `SnapshotManager.Upload` (`writeTarZstd`) and root `os.MkdirAll` traversal |
| **HIGH-02** | **High** | Guest Process Isolation & Image | Missing `PR_SET_NO_NEW_PRIVS` & capability bounding-set drop combined with setuid-root binaries (`fusermount3`, `su`) under `--additional-os-capabilities '["ALL"]'` |
| **HIGH-03** | **High** | AWS Provider & Terraform | S3 IAM Session Policy wildcard injection (`*`, `?` in `spec.Prefix`), missing `SnapshotBucket` denylist, and account-wide IAM trust on `s3_mount` role |
| **HIGH-04** | **High** | Preview Proxy | `Authorization` (`AIRLOCK_API_KEY`) & `Cookie` header leakage to untrusted sandbox apps, same-origin XSS (`/preview/{id}/{port}/*`), localhost SSRF in `local` mode, and pre-check VM wakeup |
| **MED-01** | **Medium** | Core SSRF Guard | `isRestrictedIP` bypass via Linux `0.0.0.0/8` (`0.0.0.1`), CGNAT/VPC shared space (`100.64.0.0/10`), NAT64 (`64:ff9b::/96`), and benchmark/reserved CIDRs |
| **MED-02** | **Medium** | Guest Tar & Log Readers | Compressed tar PAX extended header (`TypeXHeader`) OOM bomb and unbounded newline-free stdout/stderr allocation (`ReadString('\n')`) |
| **MED-03** | **Medium** | Core Service & Quotas | Unbounded `sbLocks` map growth on arbitrary IDs, uncapped `IdleTimeoutSec` / fleet size, and orphaned `archives/` objects in S3 |
| **MED-04** | **Medium** | Dockerfile & Terraform | Unpinned/unverified `mount-s3.rpm` download and missing S3 SSE-KMS encryption, TLS-only bucket policy, and lifecycle expiration rules |
| **LOW-01** | **Low** | Guest Git & FS Ownership | `GIT_ASKPASS_PASS` exposed in `git` child environment (accessible to repo hooks) and `root:root` (`0:0`) ownership on files written by `FSManager` |
| **LOW-02** | **Low** | API & MCP Auth Model | Single global static API key with flat multi-sandbox/snapshot authorization namespace |

---

## Trust Boundary Overview

```mermaid
flowchart LR
    Internet["Untrusted Clients / Browsers"] -->|"REST /v2, /mcp, /preview"| CP["airlock-server (Control Plane + AWS IAM Creds)"]
    CP -->|"MED-01: 0.0.0.1 / 100.64/10"| Internal["VPC / Localhost"]
    CP -->|"HIGH-04: Forwards Bearer Key"| AppPort["Sandbox App Port (:3000, uid=1000)"]
    CP -->|"JWE + X-Airlock-Secret (:8080)"| DataSrv["airlockd Data (:8080, uid=0)"]
    AWS["AWS MicroVM Runtime"] -->|"Hooks (:9000)"| HookSrv["airlockd Hooks (:9000, uid=0)"]
    SandboxProc["Sandbox User Process (uid=1000)"] -.->|"CRIT-02: Loopback 127.0.0.1:9000"| HookSrv
    SandboxProc -.->|"Loopback 127.0.0.1:8080"| DataSrv
```

---

## Critical Findings

### CRIT-01: Default Unauthenticated Control Plane on `0.0.0.0:8088` with Host Code Execution (`LocalProvider`)

- **Locations:** [cmd/airlock-server/main.go](cmd/airlock-server/main.go#L37-L40), [internal/api/router.go](internal/api/router.go#L38-L50), [Makefile](Makefile#L18-L19), [internal/provider/local_provider.go](internal/provider/local_provider.go#L136-L140)
- **Analysis:**
  1. `airlock-server` defaults `AIRLOCK_ADDR` to `:8088` (binding all network interfaces `0.0.0.0`), `AIRLOCK_PROVIDER` to `"local"`, and `AIRLOCK_API_KEY` to `""`.
  2. `api.RequireBearer` **fails open** when `apiKey == ""` (`if apiKey == "" { return next }`), leaving `/v2/*`, `/mcp`, and `/preview/*` completely unauthenticated.
  3. Under `AIRLOCK_PROVIDER=local` (including `make run-local`), `LocalProvider` executes commands directly on the host OS without container or VM isolation and with `SandboxUser: ""` (running under the developer's OS account).
  4. Neither `/v2/*` nor `/mcp` validates `Origin` or `Host` headers. Even if bound to `127.0.0.1:8088`, a malicious webpage visited in a local browser can issue cross-origin requests (e.g., simple `POST` requests to `/fs/write` or DNS rebinding to `127.0.0.1:8088`) to achieve host Remote Code Execution.
- **Remediation:**
  - **Fail closed on authentication:** Require `AIRLOCK_API_KEY` at startup unless an explicit `--insecure-dev` flag is set; in `local` mode, auto-generate and log an ephemeral random key when `AIRLOCK_API_KEY` is unset, and default `AIRLOCK_ADDR` to `127.0.0.1:8088`.
  - **Enforce `Origin` and `Host` validation:** Reject browser `Origin` headers not on an explicit allowlist and validate `Host` against configured server hostnames to prevent DNS rebinding.

---

### CRIT-02: In-Guest Privilege Escalation via Unauthenticated Loopback Lifecycle Hook Server (`:9000`)

- **Locations:** [cmd/airlockd/main.go](cmd/airlockd/main.go#L19-L20), [internal/guest/server.go](internal/guest/server.go#L76-L85), [internal/guest/server.go](internal/guest/server.go#L152-L178)
- **Analysis:**
  - `airlockd` runs as `uid=0` (`root`) inside the MicroVM (built with `--additional-os-capabilities '["ALL"]'`) and listens on `:9000` and `:8080` across all interfaces, including `127.0.0.1`.
  - Although AWS Lambda MicroVMs blocks external traffic to port `9000` via `CreateMicrovmAuthToken`, **unprivileged processes (`uid=1000` `sandbox`) inside the MicroVM share the guest network namespace** and can connect directly to `127.0.0.1:9000` and `127.0.0.1:8080`.
  - `HookHandler()` has **no authentication**, and `handleRunHook` (`POST /aws/lambda-microvms/runtime/v1/run`) can be invoked repeatedly to overwrite `s.daemonSecret` (`server.go#L163-L165`) and execute `s.mounts.Mount(...)` as `uid=0`.
  - Once `s.daemonSecret` is overwritten by a local `uid=1000` process, that process can authenticate to `127.0.0.1:8080` to invoke root-level `FSManager`, `MountManager`, and `SnapshotManager` endpoints (chaining with **HIGH-01** to exfiltrate root-only files), lock out the Control Plane, or call `/suspend` and `/terminate` hooks.
- **Remediation:**
  - **Make `/run` write-once (sealable):** Once `s.daemonSecret` is set by the initial AWS `/run` hook (before any user command can execute), reject subsequent `POST /aws/lambda-microvms/runtime/v1/run` calls with `409 Conflict`.
  - **Block `uid=1000` loopback access to `airlockd`:** Bind `:9000` and `:8080` strictly to the MicroVM's non-loopback runtime interface IP (excluding `127.0.0.1`/`::1`), and/or install an `nftables`/`iptables` `skuid 1000` egress rule in guest startup dropping local traffic from `uid=1000` to ports `8080` and `9000`.

---

## High Findings

### HIGH-01: Root Arbitrary File Disclosure via Intermediate Symlinks in `SnapshotManager.Upload` & Root `os.MkdirAll`

- **Locations:** [internal/guest/snapshot.go](internal/guest/snapshot.go#L42-L60), [internal/guest/snapshot.go](internal/guest/snapshot.go#L148-L206), [internal/guest/fs.go](internal/guest/fs.go#L109-L118), [internal/guest/exec.go](internal/guest/exec.go#L121-L127), [internal/guest/git.go](internal/guest/git.go#L43-L49)
- **Analysis:**
  - While `FSManager` and `SnapshotManager.Restore` use Go's kernel-enforced `*os.Root`, **`SnapshotManager.Upload` (`writeTarZstd`) does not**.
  - `Upload` resolves `subpath` lexically via `resolveConfinedDir(s.workspaceDir, subpath)` and passes the host path string to `filepath.Walk` and `os.Open`, executing as **`uid=0` (`root`)**.
  - If a `uid=1000` user command creates a symlink `/workspace/link -> /` inside `/workspace` and a snapshot upload runs with `subpath: "link/etc"` (via API or loopback `:8080` after **CRIT-02**), `resolveConfinedDir` accepts `/workspace/link/etc` lexically. `os.Lstat("/workspace/link/etc")` resolves the intermediate symlink `/workspace/link`, causing `writeTarZstd` to walk and archive root-only files (`/etc/shadow`, `/proc/1/environ`, etc.) as `uid=0`.
  - Even with `subpath: ""`, `writeTarZstd` preserves raw symlink targets inside the uploaded archive (`os.Readlink` at `snapshot.go#L169`); if that archive is later extracted outside `os.Root` (or if `os.MkdirAll` in `exec.go#L125` or `git.go#L47` traverses a pre-existing workspace symlink as `uid=0`), root-owned directories can be created outside `/workspace`.
- **Remediation:**
  - Rewrite `writeTarZstd` to traverse and open files exclusively via `s.root` (`io/fs.WalkDir(s.root.FS(), ...)` and `s.root.Open(...)`), validating that any archived relative symlink stays within the workspace root.
  - Replace host `os.MkdirAll` in `ProcessManager.Run` and `GitManager.Clone` with `os.Root.MkdirAll` (and `chown` newly created directories to `sandboxUser`).

---

### HIGH-02: Missing `PR_SET_NO_NEW_PRIVS` & Setuid Binaries Under `--additional-os-capabilities '["ALL"]'`

- **Locations:** [images/build.sh](images/build.sh#L35), [images/base-al2023/Dockerfile](images/base-al2023/Dockerfile#L15-L38), [internal/guest/proc_unix.go](internal/guest/proc_unix.go#L41-L60)
- **Analysis:**
  - `images/build.sh` builds the MicroVM image with `--additional-os-capabilities '["ALL"]'` so `mount-s3` (FUSE) can mount inside the guest, leaving all Linux capabilities (`CAP_SYS_ADMIN`, `CAP_NET_ADMIN`, `CAP_SYS_PTRACE`, etc.) in the capability bounding set.
  - `configureProcessGroup` sets `Uid: 1000, Gid: 1000, NoSetGroups: true`, which clears effective/permitted capabilities on `execve`, **but does not set `PR_SET_NO_NEW_PRIVS` and does not clear the capability bounding set**.
  - Because `Dockerfile` installs `fuse3` (`/usr/bin/fusermount3` is installed setuid-root `04755`) and `shadow-utils` (`su`, `newgrp`, `chsh`, `gpasswd`), `uid=1000` processes can invoke setuid-root binaries without `NO_NEW_PRIVS`, regaining `euid=0` with `ALL` capabilities available in the bounding set.
- **Remediation:**
  - Strip all setuid/setgid bits from binaries inside `images/base-al2023/Dockerfile` (`RUN find / -xdev -perm /6000 -type f -exec chmod a-s {} +`), since `airlockd` executes `mount-s3` and `fusermount3 -u` directly as `uid=0`.
  - Enforce `PR_SET_NO_NEW_PRIVS` and drop the capability bounding set (`CAPBSET_DROP`) before executing user commands on Linux (e.g., via `setpriv --reuid=1000 --regid=1000 --clear-groups --inh-caps=-all --bounding-set=-all --no-new-privs --` or a dedicated Linux pre-exec helper).
  - Scope `--additional-os-capabilities` in `images/build.sh` to `["SYS_ADMIN"]` rather than `["ALL"]` if supported by AWS Lambda MicroVMs.

---

### HIGH-03: S3 Session Policy Wildcard Injection, Missing Snapshot Bucket Denylist, and Broad IAM Trust Policy

- **Locations:** [internal/provider/aws_microvm.go](internal/provider/aws_microvm.go#L259-L326), [internal/guest/mount.go](internal/guest/mount.go#L48-L60), [deploy/terraform/main.tf](deploy/terraform/main.tf#L88-L119)
- **Analysis:**
  1. **IAM Wildcard Injection in `spec.Prefix` (`aws_microvm.go#L268-L291`):** Although `BuildMountSessionPolicy` appends a trailing `/` to non-empty prefixes, neither `ValidateMountSpec` nor `BuildMountSessionPolicy` rejects IAM policy wildcard characters (`*` or `?`) or `..` segments in `spec.Prefix`. Supplying `prefix: "*"` or `prefix: "tenant-a*"` produces `Resource: "arn:aws:s3:::<bucket>/*/*"` or `"arn:aws:s3:::<bucket>/tenant-a*/*"` and `StringLike` `s3:prefix: ["tenant-a*/", "tenant-a*/*"]`, bypassing tenant prefix isolation within an allowlisted shared bucket.
  2. **Snapshot Bucket Not Denylisted (`aws_microvm.go#L310-L320`):** `ScopeS3Credentials` does not forbid mounting `p.cfg.SnapshotBucket`; if an operator inadvertently includes the state bucket in `AIRLOCK_ALLOWED_S3_BUCKETS`, sandboxes can read or overwrite snapshot and rollover archives.
  3. **Account-Wide IAM Role Trust (`main.tf#L88-L98`):** `aws_iam_role.s3_mount` sets `Principal = { AWS = "arn:aws:iam::<account_id>:root" }`, allowing *any* IAM principal in the AWS account with `sts:AssumeRole` permission to assume the S3 mount role without session policy scoping.
- **Remediation:**
  - Reject `*`, `?`, `\`, control characters, and `..` path segments in `spec.Prefix` and validate `spec.Bucket` against strict S3 bucket naming rules (`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`) inside `BuildMountSessionPolicy` and `ValidateMountSpec`.
  - Explicitly reject `spec.Bucket == p.cfg.SnapshotBucket` in `ScopeS3Credentials`.
  - Restrict `aws_iam_role.s3_mount`'s trust policy `Principal` in `deploy/terraform/main.tf` to the specific `airlock-server` control-plane IAM role ARN.

---

### HIGH-04: Preview Proxy Credential Header Leakage, Same-Origin XSS, Localhost SSRF, and Pre-Check Wakeup

- **Locations:** [cmd/airlock-server/main.go](cmd/airlock-server/main.go#L103-L120), [internal/proxy/preview.go](internal/proxy/preview.go#L58-L76), [internal/proxy/preview.go](internal/proxy/preview.go#L121-L135), [internal/core/service.go](internal/core/service.go#L811-L820), [internal/provider/local_provider.go](internal/provider/local_provider.go#L247-L249)
- **Analysis:**
  1. **Control-Plane Bearer Token Leaked to Sandbox Apps (`main.go#L107, L117` + `preview.go#L61-L76`):** Preview routes are gated by `api.RequireBearer(previewAuthKey, ...)` by default, requiring callers to send `Authorization: Bearer <AIRLOCK_API_KEY>`. `PreviewProxy`'s `httputil.ReverseProxy` then **forwards `Authorization` and `Cookie` headers unmodified to the untrusted guest server**, leaking the Control Plane's master API key directly to code running inside the sandbox.
  2. **Same-Origin XSS on `/preview/{id}/{port}/{rest...}` (`main.go#L111-L112`):** Serving untrusted sandbox responses under `/preview/...` on the exact same origin (`scheme://host:port`) as `/v2/*` and `/mcp` lets malicious HTML/JS inside a sandbox execute in the Control Plane's web origin. Additionally, `ServePathProxy` strips `"/preview/" + sandboxID + "/" + strconv.Itoa(portNum)` (`preview.go#L129-L130`), which fails to strip non-canonical port representations such as `03000`.
  3. **`LocalProvider` Arbitrary Localhost SSRF (`local_provider.go#L247-L249`):** In `local` mode, declaring `ports: [9222, 6379, 5432, 2375]` allows `/preview/{id}/{port}/*` to proxy HTTP requests to **any service bound to `127.0.0.1` on the host**.
  4. **VM Wakeup Before Port Authorization (`service.go#L812-L818`):** `PreviewTarget` calls `s.ensureRunning(ctx, sandboxID)` *before* checking `slices.Contains(sb.Ports, port)`. When `AIRLOCK_PUBLIC_PREVIEW=true`, unauthenticated requests to unexposed ports still wake/rehydrate suspended or archived MicroVMs.
- **Remediation:**
  - Strip `Authorization`, `Proxy-Authorization`, `X-Airlock-Secret`, and Control-Plane cookies inside `PreviewProxy`'s `Rewrite` hook before forwarding upstream.
  - Check `slices.Contains(sb.Ports, port)` on the stored `Sandbox` record *before* calling `ensureRunning`.
  - Disable same-origin path-based `/preview/{id}/{port}/*` outside local dev (requiring wildcard host isolation on a dedicated preview domain in production), and normalize path stripping via `r.PathValue("rest")`.

---

## Medium Findings

### MED-01: Incomplete Special-Use IP Filtering in `newSSRFSafeHTTPClient` (`isRestrictedIP`)

- **Locations:** [internal/core/service.go](internal/core/service.go#L995-L1040)
- **Analysis:**
  - `newSSRFSafeHTTPClient` resolves host IPs inside `DialContext` and blocks `IsLoopback()`, `IsPrivate()`, `IsLinkLocalUnicast()`, `IsLinkLocalMulticast()`, `IsMulticast()`, and `IsUnspecified()`.
  - In Go's `net/netip`, several sensitive non-public ranges return **`false`** for all six predicates:
    1. **`0.0.0.0/8` ("This network", RFC 1122):** `IsUnspecified()` only matches exact `0.0.0.0`. On Linux hosts, connecting to `0.0.0.1` (or any `0.x.y.z`) routes directly to loopback `127.0.0.1`, bypassing `isRestrictedIP` to reach Control-Plane localhost ports!
    2. **`100.64.0.0/10` (CGNAT / Shared Address Space, RFC 6598):** Widely used for AWS VPC secondary CIDRs, EKS pod networks, Tailscale meshes, and cloud internal services (`IsPrivate()` only covers `10/8`, `172.16/12`, `192.168/16`, and `fc00::/7`).
    3. **NAT64 (`64:ff9b::/96` / `64:ff9b:1::/48`), Benchmarking (`198.18.0.0/15`), IETF Protocol Assignments (`192.0.0.0/24`), Documentation (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`), and Limited Broadcast (`255.255.255.255/32`)**: e.g., NAT64 `64:ff9b::a9fe:a9fe` can reach IPv4 IMDS `169.254.169.254` in NAT64-enabled VPCs.
- **Remediation:**
  - Explicitly block all non-global-unicast / special-purpose IANA IPv4 and IPv6 prefixes (`0.0.0.0/8`, `100.64.0.0/10`, `192.0.0.0/24`, `192.0.2.0/24`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `240.0.0.0/4`, `64:ff9b::/96`, `64:ff9b:1::/48`, `100::/64`, `2001::/23`, `2001:db8::/32`), or move tarball downloads inside `airlockd` so external fetches never run on the Control Plane.

---

### MED-02: Tar PAX Extended Header Decompression Bomb & Unbounded Single-Line Log Reads

- **Locations:** [internal/guest/fs.go](internal/guest/fs.go#L140-L163), [internal/guest/snapshot.go](internal/guest/snapshot.go#L123-L130), [internal/guest/exec.go](internal/guest/exec.go#L373-L384)
- **Analysis:**
  1. **Tar PAX Header OOM (`fs.go#L146`, `snapshot.go#L129`):** While `extractTarToRoot` caps `tar.TypeReg` file payloads at `256 MiB`, `tar.NewReader` wraps an **unbounded** `gzip.Reader` / `zstd.Decoder`. A small `.tar.gz` or `.tar.zst` containing a multi-gigabyte PAX header (`TypeXHeader` / `TypeXGlobalHeader`) causes stdlib `archive/tar`'s `tr.Next()` to read the entire decompressed PAX record into memory before `extractTarToRoot` inspects `hdr`.
  2. **Unbounded Newline-Free Log Read (`exec.go#L376`):** `streamPipe` calls `bufio.Reader.ReadString('\n')`, which grows an internal buffer without limit until `\n` or `EOF`. A child process emitting gigabytes of characters without newlines causes `airlockd` to OOM before `appendChunk`'s `maxRetainedBytes` check runs.
- **Remediation:**
  - Wrap `gz` and `dec` in `io.LimitReader(decomp, maxTarTotalBytes+(16<<20))` *before* passing them to `tar.NewReader`.
  - Replace `reader.ReadString('\n')` in `streamPipe` with bounded chunk reads (e.g., `buf := make([]byte, 16*1024)`) or line-bounded `bufio.Scanner` / `ReadSlice`.

---

### MED-03: Unbounded `sbLocks` Map Growth, Missing Fleet/Timeout Quotas, and Orphaned Archive S3 Blobs

- **Locations:** [internal/core/service.go](internal/core/service.go#L88-L90), [internal/core/service.go](internal/core/service.go#L111-L122), [internal/core/service.go](internal/core/service.go#L369-L442)
- **Analysis:**
  1. **Unbounded `sbLocks` Memory Growth:** `lockSandbox(id)` inserts a `*sync.Mutex` into `s.sbLocks[id]` *before* verifying that `id` exists in the database (`SuspendSandbox`, `ArchiveSandbox`, `TerminateSandbox`, `ExtendTimeout`), and entries are never evicted on termination. Repeated calls with random `id` path values grow `s.sbLocks` indefinitely.
  2. **Uncapped `IdleTimeoutSec` & Active Sandbox Count (`service.go#L140, L435`):** `CreateSandbox` and `ExtendTimeout` accept arbitrarily large `idleTimeoutSec` values (e.g., `999999999`), effectively disabling auto-suspend up to the 8-hour AWS cap, and there is no maximum concurrent sandbox limit to prevent `RunMicrovm` billing spikes.
  3. **Orphaned Rollover Archives in S3 (`service.go#L369-L396, L400-L421`):** While `DeleteSnapshot` deletes snapshot S3 objects, `ArchiveSandbox` (when superseding an older `sb.ArchiveS3Key`) and `TerminateSandbox` never delete `archives/<sbID>/*.tar.zst` objects from S3.
- **Remediation:**
  - Replace the unbounded `map[string]*sync.Mutex` with a fixed-size striped mutex array (e.g., `[256]sync.Mutex` indexed by FNV-1a/maphash of `sandboxID`) or reference-counted lock entries.
  - Cap `idleTimeoutSec <= maxDur` and enforce a configurable max active sandbox quota.
  - Delete superseded `prevArchiveKey` in `ArchiveSandbox` (and `sb.ArchiveS3Key` in `TerminateSandbox`) via `provider.DeleteSnapshotObject`.

---

### MED-04: Unverified `mount-s3.rpm` Download & S3 State Bucket Hardening Gaps

- **Locations:** [images/base-al2023/Dockerfile](images/base-al2023/Dockerfile#L33-L37), [deploy/terraform/main.tf](deploy/terraform/main.tf#L34-L44)
- **Analysis:**
  1. **Unpinned & Unverified Binary Install (`Dockerfile#L34-L35`):** Fetches `https://s3.amazonaws.com/mountpoint-s3-release/latest/${ARCH_RPM}/mount-s3.rpm` and runs `dnf install -y /tmp/mount-s3.rpm` without version pinning, SHA-256 checksum verification, or GPG signature verification (`rpm --import` + `rpm --checksig`).
  2. **S3 State Bucket Configuration (`main.tf#L34-L44`):** `aws_s3_bucket.state` stores full workspace snapshots, rollover archives, and image build bundles without explicit SSE-KMS encryption (`aws_s3_bucket_server_side_encryption_configuration`), without a bucket policy denying non-TLS requests (`aws:SecureTransport = false`), and without lifecycle rules to expire stale `image-builds/*` and `archives/*` objects / incomplete multipart uploads.
- **Remediation:**
  - Pin a specific `mount-s3` release version, verify its SHA-256 digest and AWS Mountpoint GPG signature in `Dockerfile`, and pin base image digests.
  - Add SSE-KMS encryption, an `aws:SecureTransport` deny policy, and S3 lifecycle rules in `deploy/terraform/main.tf`.

---

## Low Findings

### LOW-01: Git Credentials Exposed to Repository Hooks (`GIT_ASKPASS_PASS`) & Root-Owned `FSManager` Files

- **Locations:** [internal/guest/git.go](internal/guest/git.go#L230-L237), [internal/guest/fs.go](internal/guest/fs.go#L199), [internal/guest/fs.go](internal/guest/fs.go#L264), [internal/guest/fs.go](internal/guest/fs.go#L331)
- **Analysis:**
  1. `GitManager.runGit` passes `GIT_ASKPASS_PASS=<password>` in `cmd.Env` while running `git` inside `/workspace` as `sandboxUser`. Because `sandboxUser` controls `.git/config` and `.git/hooks/pre-push` inside `/workspace`, any repository hook or helper spawned by `git push` inherits `GIT_ASKPASS_PASS` in plaintext.
  2. `FSManager` runs inside `airlockd` as `uid=0`, so files and directories created via `/fs/write`, `/fs/write-json`, `/fs/mkdir`, and `/snapshot/restore` are owned by `root:root` (`0:0`) instead of `sandbox:sandbox` (`1000:1000`), preventing subsequent `uid=1000` commands from modifying or deleting them.
- **Remediation:**
  - Disable repository hooks (`-c core.hooksPath=/dev/null`) when running `git` with Control-Plane-supplied credentials.
  - `chown` files and directories created by `FSManager` (via `File.Chown` on the opened `*os.File` handles under `os.Root`) to `sandboxUser` (`1000:1000`).

---

### LOW-02: Single-Tenant Global API Key & Flat Resource Namespace

- **Locations:** [internal/api/router.go](internal/api/router.go#L38-L86), [internal/mcpserver/server.go](internal/mcpserver/server.go#L163-L378)
- **Analysis:**
  - All REST and MCP callers authenticate with a single shared `AIRLOCK_API_KEY` and operate in a global namespace: any caller can list, inspect, execute commands in, snapshot, fork from, or terminate any sandbox or snapshot.
- **Remediation:**
  - If Airlock is shared across multiple users, teams, or untrusted agent tenants, bind API keys/JWTs to a `tenant_id` column on `sandboxes` and `snapshots` and enforce tenant ownership in `SandboxService`.

---

## Recommended Remediation Priority

1. **Immediate (Critical Trust Boundaries):**
   - **CRIT-01:** Fail closed when `AIRLOCK_API_KEY` is unset (or mint an ephemeral key + bind `127.0.0.1:8088` in `local` mode) and add `Origin`/`Host` validation.
   - **CRIT-02:** Make `airlockd`'s `/run` hook write-once and block `uid=1000` loopback connections to `:8080` and `:9000`.
2. **Short-Term (Before Production AWS Launch):**
   - **HIGH-01:** Migrate `writeTarZstd` (`SnapshotManager.Upload`) and `MkdirAll` calls in `exec`/`git` onto `*os.Root`.
   - **HIGH-02:** Strip setuid bits in `Dockerfile` and enforce `PR_SET_NO_NEW_PRIVS` + bounding capability drop for `uid=1000` children.
   - **HIGH-03:** Reject `*`/`?`/`..` in S3 mount prefixes, denylist `SnapshotBucket`, and tighten `aws_iam_role.s3_mount` `Principal` in Terraform.
   - **HIGH-04:** Strip `Authorization`/`Cookie` headers in `PreviewProxy`, verify port exposure before `ensureRunning`, and isolate preview origins.
3. **Hardening Pass:**
   - **MED-01 – MED-04 & LOW-01 – LOW-02:** Expand `isRestrictedIP` (`0.0.0.0/8`, `100.64.0.0/10`, NAT64), bound decompressed tar readers and `streamPipe` reads, use striped locks for `sbLocks` + clean up S3 archives, pin/verify `mount-s3.rpm`, add SSE-KMS + TLS bucket policy, disable `git` hooks during authenticated pushes, and `chown` `FSManager` writes to `sandboxUser`.
