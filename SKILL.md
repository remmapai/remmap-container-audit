---
name: remmap-container-audit
description: Audit Dockerfiles, Containerfiles, Docker Compose files, and OCI container runtime JSON configs offline against 24 CIS Docker and supply-chain security rules (CTR001-CTR024).
---

# remmap-container-audit

Zero-dependency Python 3.10+ offline container security auditor with text, JSON, and SARIF 2.1.0 output.

## When to use

- Reviewing Dockerfiles, Containerfiles, `docker-compose.yml` / `compose.yaml`, or OCI runtime `config.json` before building or deploying containers.
- Enforcing CIS Docker Benchmark controls: non-root `USER`, pinned base image digests, dropped Linux capabilities, read-only root filesystems, `no-new-privileges`, seccomp/AppArmor confinement, and resource limits.
- Catching supply-chain and secret leaks (`curl | bash`, hardcoded credentials in `ENV`/`ARG`, remote `ADD`, TLS bypasses, Docker socket mounts).
- Gating CI/CD pull requests with SARIF 2.1.0 reports for GitHub Code Scanning.

## Commands

```bash
remmap-container-audit . --fail-on high
remmap-container-audit Dockerfile docker-compose.yml --format json
remmap-container-audit . --format sarif --output container-audit.sarif
remmap-container-audit . --ignore CTR003,CTR011 --fail-on medium
remmap-container-audit --rules
```

## Inline suppression

Add `# remmap-container-audit: ignore CTR003` on the finding line or the line immediately above it.
