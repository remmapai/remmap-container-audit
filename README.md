> **Consolidated into flagship [`remmapai/remmap`](https://github.com/remmapai/remmap) (`v0.10.0+`).**
>
> All rules and capabilities from `remmap-container-audit` (CTR001-CTR024, 24 rules) now live in the unified modular flagship CLI (`pip install remmap` / `uvx remmap`) under `remmap container <path>` (module: `infra`).
> This standalone repository is archived for historical reference. Please open issues and pull requests in [`remmapai/remmap`](https://github.com/remmapai/remmap).

---

# remmap-container-audit

[![CI](https://github.com/remmapai/remmap-container-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/remmapai/remmap-container-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)

Zero-dependency offline security auditor for **Dockerfiles**, **Containerfiles**, **Docker Compose** (`docker-compose.yml` / `compose.yaml`), and **OCI runtime JSON configs**. Enforces 24 high-signal CIS Docker Benchmark and supply-chain security rules (`CTR001`–`CTR024`) with human table, JSON, and **SARIF 2.1.0** output.

## Install

```bash
# PyPI
pip install remmap-container-audit

# Homebrew (macOS / Linux)
brew install remmapai/tap/remmap-container-audit

# Scoop (Windows)
scoop bucket add remmap https://github.com/remmapai/scoop-bucket
scoop install remmap/remmap-container-audit
```

## Quickstart

```bash
# Audit current directory (exits non-zero on high/critical findings)
remmap-container-audit .

# Audit specific files and write SARIF 2.1.0
remmap-container-audit Dockerfile docker-compose.yml --format sarif --output container.sarif

# JSON output with custom severity threshold and rule exclusions
remmap-container-audit . --format json --fail-on medium --ignore CTR003,CTR011

# List all 24 rules
remmap-container-audit --rules
```

## GitHub Action

```yaml
- uses: remmapai/remmap-container-audit@v0.1.0
  with:
    path: "."
    fail-on: "high"
    sarif-file: "container-audit.sarif"
```

## Rules (`CTR001`–`CTR024`)

| Rule | Severity | Reference | Description |
| :--- | :--- | :--- | :--- |
| `CTR001` | High | CIS Docker 4.1 | Container runs as root or omits non-root `USER` |
| `CTR002` | Medium | CIS Docker 4.7 | Unpinned base image tag (`:latest` or untagged) |
| `CTR003` | Low | SLSA Build L2 | Base image not pinned by immutable `@sha256:` digest |
| `CTR004` | Critical | CWE-494 | Remote script piped directly into shell (`curl \| bash`) |
| `CTR005` | Critical | CIS Docker 4.10 | Hardcoded secret or credential in `ENV`, `ARG`, or `environment` |
| `CTR006` | Critical | CIS Docker 5.4 | Privileged container mode enabled (`privileged: true`) |
| `CTR007` | High | CIS Docker 5.3 | Dangerous Linux capability added (`ALL`, `SYS_ADMIN`, `NET_ADMIN`, etc.) |
| `CTR008` | Medium | CIS Docker 5.3 | Default Linux capabilities not dropped (`cap_drop: [ALL]`) |
| `CTR009` | Critical | CIS Docker 5.9/5.15/5.16 | Host namespace sharing (`network_mode`, `pid`, `ipc`, `uts`: `host`) |
| `CTR010` | Critical | CIS Docker 5.31 | Container runtime socket mounted (`/var/run/docker.sock`, etc.) |
| `CTR011` | Low | CIS Docker 4.6 | Missing `HEALTHCHECK` configuration |
| `CTR012` | High | CIS Docker 4.9 | `ADD` instruction fetches remote URL |
| `CTR013` | Medium | CWE-732 | World-writable file permissions (`chmod 777` / `o+w`) |
| `CTR014` | High | CIS Docker 4.8 | `sudo` or SUID/SGID privilege escalation binary configured |
| `CTR015` | Medium | CIS Docker 5.12 | Container root filesystem is writable (`read_only: true` missing) |
| `CTR016` | High | CIS Docker 5.25 | `no-new-privileges:true` security option not enabled |
| `CTR017` | Critical | CIS Docker 5.1/5.2/5.21 | Seccomp, AppArmor, or SELinux confinement disabled |
| `CTR018` | High | CIS Docker 5.7 | Sensitive administrative port exposed (`22`, `23`, `2375`, `2376`, `3389`, `5900`) |
| `CTR019` | Medium | CIS Docker 5.13 | Port published on all host interfaces (`0.0.0.0`) |
| `CTR020` | Medium | CIS Docker 5.10/5.11 | Missing memory or CPU resource limits |
| `CTR021` | High | CWE-295 | TLS verification disabled or insecure package transport |
| `CTR022` | Low | CIS Docker 4.3 | Package manager cache left in image layer |
| `CTR023` | Medium | CWE-1104 | Unpinned package versions in `pip` or `npm` install |
| `CTR024` | Medium | CWE-200 | Broad build-context copy (`COPY . .` or `ADD . .`) |

## Inline Suppression

Suppress a specific rule on a line or the line below it:

```dockerfile
# remmap-container-audit: ignore CTR003
FROM python:3.12.8-slim
```

## License

MIT — see [LICENSE](LICENSE). Built by [RemMap](https://remmap.com/tools).
