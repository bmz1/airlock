# Contributing to Airlock

Thank you for your interest in contributing to Airlock!

## Prerequisites

- **Go 1.27.4+**
- Optional: Terraform `>= 1.6` (for `deploy/terraform` validation)

## Development Workflow

```bash
# Format & static analysis
gofmt -w .
go vet ./...
GOOS=linux GOARCH=amd64 go vet ./...

# Run unit, synctest, and end-to-end REST/MCP integration tests with race detector
go test -race ./...

# Build local binaries and verify static Linux guest daemon cross-compilation
make build
make build-linux-daemon
```

## Guidelines

- Keep business logic in `internal/core/SandboxService`; keep REST (`internal/api`) and MCP (`internal/mcpserver`) thin.
- Prefer the Go standard library (`net/http.ServeMux`, `os.Root`, `log/slog`, `testing/synctest`, `errors.AsType`, `slices`/`maps`/`cmp`). Do not add third-party HTTP routers or UUID libraries.
- Preserve all guest confinement and fail-closed security invariants (`os.Root`, `setpriv` privilege drop without untrusted root env vars, write-once `/run` hook, local-port `nftables` guard, SSRF IP filtering, S3 Files allowlist).
- Include focused unit or integration tests for new behavior and bug fixes.
- Open a pull request against `main` with a concise summary of the change and test results.
