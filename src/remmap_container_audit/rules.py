"""Rule catalog for remmap-container-audit (CTR001-CTR024)."""

from __future__ import annotations

from dataclasses import dataclass

SEVERITY_ORDER = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}

SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    category: str
    reference: str
    description: str
    remediation: str


RULES: tuple[Rule, ...] = (
    Rule(
        id="CTR001",
        title="Container runs as root or omits non-root USER",
        severity="high",
        category="privilege",
        reference="CIS Docker 4.1 / CWE-250",
        description="Final container stage or runtime configuration executes as UID 0 (root).",
        remediation="Create and switch to a dedicated non-root USER (e.g., USER 10001:10001) in the final stage or service.",
    ),
    Rule(
        id="CTR002",
        title="Unpinned base image tag (:latest or untagged)",
        severity="medium",
        category="supply-chain",
        reference="CIS Docker 4.7 / CWE-1104",
        description="Image reference omits a specific version tag or uses the mutable :latest tag.",
        remediation="Pin the image to an explicit immutable version tag (e.g., python:3.12.8-slim).",
    ),
    Rule(
        id="CTR003",
        title="Base image not pinned by immutable SHA-256 digest",
        severity="low",
        category="supply-chain",
        reference="SLSA Build L2 / CWE-494",
        description="Image reference does not include an immutable @sha256:<digest> pin.",
        remediation="Pin images by digest (e.g., python:3.12.8-slim@sha256:...) to prevent tag-mutation attacks.",
    ),
    Rule(
        id="CTR004",
        title="Remote script piped directly into shell",
        severity="critical",
        category="supply-chain",
        reference="CWE-494",
        description="RUN instruction downloads and pipes remote content directly into sh/bash without verification.",
        remediation="Download artifacts explicitly, verify their SHA-256 checksum, and execute locally.",
    ),
    Rule(
        id="CTR005",
        title="Hardcoded secret or credential in ENV, ARG, or environment",
        severity="critical",
        category="secrets",
        reference="CIS Docker 4.10 / CWE-798",
        description="Sensitive secret, password, API token, or private key is embedded in container build or runtime config.",
        remediation="Inject secrets at runtime via Docker secrets, BuildKit --mount=type=secret, or a secret manager.",
    ),
    Rule(
        id="CTR006",
        title="Privileged container mode enabled",
        severity="critical",
        category="privilege",
        reference="CIS Docker 5.4 / CWE-250",
        description="Container runs with privileged: true, granting near-complete host access.",
        remediation="Remove privileged: true and grant only the minimal Linux capabilities required.",
    ),
    Rule(
        id="CTR007",
        title="Dangerous Linux capability added",
        severity="high",
        category="privilege",
        reference="CIS Docker 5.3 / CWE-250",
        description="Container grants high-risk Linux capabilities (e.g., ALL, SYS_ADMIN, NET_ADMIN, SYS_PTRACE, SYS_MODULE).",
        remediation="Drop ALL capabilities and add back only minimal non-privileged capabilities if strictly required.",
    ),
    Rule(
        id="CTR008",
        title="Default Linux capabilities not dropped",
        severity="medium",
        category="privilege",
        reference="CIS Docker 5.3 / CWE-250",
        description="Compose service does not specify cap_drop: [ALL] to strip default Linux capabilities.",
        remediation="Add cap_drop: [ALL] to the service and explicitly allowlist only needed capabilities.",
    ),
    Rule(
        id="CTR009",
        title="Host namespace sharing enabled",
        severity="critical",
        category="isolation",
        reference="CIS Docker 5.9, 5.15, 5.16 / CWE-284",
        description="Container shares host network, PID, IPC, UTS, or user namespace.",
        remediation="Remove network_mode/pid/ipc/uts/userns_mode: host to preserve container isolation.",
    ),
    Rule(
        id="CTR010",
        title="Container runtime socket mounted into container",
        severity="critical",
        category="isolation",
        reference="CIS Docker 5.31 / CWE-250",
        description="Host Docker, containerd, CRI-O, or Podman socket is bind-mounted into the container, enabling host root escape.",
        remediation="Remove runtime socket mounts or isolate via a tightly scoped, read-only proxy.",
    ),
    Rule(
        id="CTR011",
        title="Missing HEALTHCHECK configuration",
        severity="low",
        category="reliability",
        reference="CIS Docker 4.6",
        description="Final Dockerfile stage or Compose service does not define a HEALTHCHECK (or disables it with NONE).",
        remediation="Add a lightweight HEALTHCHECK instruction or Compose healthcheck block.",
    ),
    Rule(
        id="CTR012",
        title="ADD instruction fetches remote URL",
        severity="high",
        category="supply-chain",
        reference="CIS Docker 4.9 / CWE-494",
        description="ADD with an HTTP/HTTPS/FTP URL fetches unverified remote files and auto-extracts archives.",
        remediation="Use COPY for local files, or download remote files with curl/wget plus SHA-256 checksum verification.",
    ),
    Rule(
        id="CTR013",
        title="World-writable file permissions (chmod 777 / o+w)",
        severity="medium",
        category="filesystem",
        reference="CWE-732",
        description="RUN instruction grants world-writable permissions (777, a+rwx, or o+w).",
        remediation="Use least-privilege permissions (e.g., 0755 for directories, 0644 or 0640 for files).",
    ),
    Rule(
        id="CTR014",
        title="sudo or SUID/SGID privilege escalation binary configured",
        severity="high",
        category="privilege",
        reference="CIS Docker 4.8 / CWE-250",
        description="RUN instruction installs or invokes sudo/su or sets SUID/SGID bits on binaries.",
        remediation="Perform root setup steps before switching USER and avoid installing sudo or SUID/SGID binaries.",
    ),
    Rule(
        id="CTR015",
        title="Container root filesystem is writable",
        severity="medium",
        category="filesystem",
        reference="CIS Docker 5.12 / CWE-732",
        description="Compose service or OCI config does not mount the root filesystem read-only (read_only: true).",
        remediation="Set read_only: true and mount explicit tmpfs volumes for writable scratch directories.",
    ),
    Rule(
        id="CTR016",
        title="no-new-privileges security option not enabled",
        severity="high",
        category="privilege",
        reference="CIS Docker 5.25 / CWE-250",
        description="Compose service or OCI config does not set no-new-privileges:true to block setuid/setgid escalation.",
        remediation="Add 'no-new-privileges:true' under security_opt (or set process.noNewPrivileges: true in OCI config).",
    ),
    Rule(
        id="CTR017",
        title="Seccomp, AppArmor, or SELinux confinement disabled",
        severity="critical",
        category="isolation",
        reference="CIS Docker 5.1, 5.2, 5.21 / CWE-693",
        description="Container explicitly disables seccomp, AppArmor, or SELinux confinement (unconfined / label:disable).",
        remediation="Remove unconfined/disable overrides and apply default or custom least-privilege security profiles.",
    ),
    Rule(
        id="CTR018",
        title="Sensitive administrative port exposed",
        severity="high",
        category="network",
        reference="CIS Docker 5.7 / CWE-200",
        description="Container exposes sensitive administrative or daemon ports (22, 23, 2375, 2376, 3389, 5900).",
        remediation="Do not run SSH/Telnet/Docker daemons inside containers or expose administrative ports publicly.",
    ),
    Rule(
        id="CTR019",
        title="Port published on all host interfaces (0.0.0.0)",
        severity="medium",
        category="network",
        reference="CIS Docker 5.13 / CWE-668",
        description="Compose port mapping binds to 0.0.0.0 or omits an explicit host interface bind address.",
        remediation="Bind local services explicitly to 127.0.0.1 (e.g., 127.0.0.1:8080:8080) or terminate behind a reverse proxy.",
    ),
    Rule(
        id="CTR020",
        title="Missing memory or CPU resource limits",
        severity="medium",
        category="reliability",
        reference="CIS Docker 5.10, 5.11 / CWE-770",
        description="Compose service or OCI config does not enforce memory and CPU limits, risking host resource exhaustion.",
        remediation="Set deploy.resources.limits (memory and cpus) or mem_limit/cpus on every service.",
    ),
    Rule(
        id="CTR021",
        title="TLS verification disabled or insecure package transport",
        severity="high",
        category="crypto",
        reference="CWE-295",
        description="Configuration disables TLS certificate validation (curl -k, wget --no-check-certificate, pip --trusted-host, NODE_TLS_REJECT_UNAUTHORIZED=0).",
        remediation="Remove TLS bypass flags and install required CA certificates into the container trust store.",
    ),
    Rule(
        id="CTR022",
        title="Package manager cache left in image layer",
        severity="low",
        category="hygiene",
        reference="CIS Docker 4.3",
        description="Package installation leaves cache/index files in image layer (missing apt lists cleanup, apk --no-cache, or pip --no-cache-dir).",
        remediation="Clean package caches in the same RUN layer (e.g., rm -rf /var/lib/apt/lists/*, apk add --no-cache, pip install --no-cache-dir).",
    ),
    Rule(
        id="CTR023",
        title="Unpinned package versions in pip or npm install",
        severity="medium",
        category="supply-chain",
        reference="CWE-1104",
        description="RUN instruction installs Python or Node packages without pinned versions or lockfiles.",
        remediation="Pin exact package versions (pkg==1.2.3) or install from a hash-pinned lockfile (requirements.txt / package-lock.json).",
    ),
    Rule(
        id="CTR024",
        title="Broad build-context copy (COPY . . or ADD . .)",
        severity="medium",
        category="secrets",
        reference="CWE-200",
        description="Copies the entire build context root into the image, risking accidental inclusion of .git, .env, or credentials.",
        remediation="Copy only explicit required files/directories (e.g., COPY src/ ./src/) and maintain a strict .dockerignore.",
    ),
)

RULES_BY_ID: dict[str, Rule] = {r.id: r for r in RULES}
