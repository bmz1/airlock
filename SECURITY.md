# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in Airlock (especially involving guest isolation, privilege separation, path confinement, IAM scoping, or preview proxy boundaries), **please do not open a public GitHub issue**.

Instead, report it privately via **GitHub Security Advisories** ("Report a vulnerability" in the repository's **Security** tab).

Please include:
- A clear description of the issue and affected component (`airlockd`, `airlock-server`, Terraform, Dockerfile, etc.)
- Steps to reproduce or a minimal proof of concept
- Potential impact and any suggested remediation

We will acknowledge receipt promptly and coordinate a fix before public disclosure.

## Security Model & Known Boundaries

- **Production isolation (`AIRLOCK_PROVIDER=aws`)**: Each sandbox runs inside a dedicated AWS Lambda MicroVM (Firecracker). `airlockd` drops user commands to `uid=1000` (`sandbox`) via `setpriv` (`--no-new-privs`, `--bounding-set=-all`, `--inh-caps=-all`, `--clear-groups`) with a minimal root environment before applying user environment variables, seals the `/run` hook after initialization, and installs an `nftables`/`iptables` local-address guard blocking `uid=1000` access to `:8080` and `:9000`.
- **Local development (`AIRLOCK_PROVIDER=local`)**: Runs commands directly on the host OS without VM or container isolation. Never expose `local` mode beyond `127.0.0.1` or use it for untrusted code.
- **SQLite state file**: `airlock.db` stores per-sandbox `daemon_secret` values; restrict filesystem permissions (e.g. `0600`) on production hosts.
