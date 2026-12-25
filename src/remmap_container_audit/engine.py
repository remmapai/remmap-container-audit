"""Core static analysis engine for Dockerfiles, Compose files, and OCI runtime configs."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from remmap_container_audit.rules import RULES_BY_ID, SEVERITY_ORDER
from remmap_container_audit.yaml_lite import parse_yaml_with_lines

DANGEROUS_CAPS = {
    "ALL",
    "SYS_ADMIN",
    "NET_ADMIN",
    "SYS_PTRACE",
    "SYS_MODULE",
    "DAC_OVERRIDE",
    "DAC_READ_SEARCH",
    "NET_RAW",
    "SYS_RAWIO",
    "SYS_BOOT",
    "MAC_ADMIN",
    "MAC_OVERRIDE",
    "CAP_ALL",
    "CAP_SYS_ADMIN",
    "CAP_NET_ADMIN",
    "CAP_SYS_PTRACE",
    "CAP_SYS_MODULE",
    "CAP_DAC_OVERRIDE",
    "CAP_DAC_READ_SEARCH",
    "CAP_NET_RAW",
    "CAP_SYS_RAWIO",
}

SENSITIVE_PORTS = {22, 23, 2375, 2376, 3389, 5900}

SOCKET_PATTERNS = (
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/run/containerd/containerd.sock",
    "/var/run/crio/crio.sock",
    "/run/podman/podman.sock",
)

SECRET_KEY_RE = re.compile(
    r"(?:^|_)(?:PASSWORD|PASSWD|SECRET|API_KEY|APIKEY|ACCESS_KEY|SECRET_KEY|"
    r"PRIVATE_KEY|AUTH_TOKEN|ACCESS_TOKEN|BEARER_TOKEN|TOKEN|AWS_SECRET_ACCESS_KEY|"
    r"DATABASE_PASSWORD|DB_PASSWORD|GH_TOKEN|GITHUB_TOKEN|NPM_TOKEN|OPENAI_API_KEY)$",
    re.IGNORECASE,
)

SECRET_VALUE_RE = re.compile(
    r"(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|"
    r"sk-[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)"
)

PLACEHOLDER_RE = re.compile(
    r"^(?:\$\{?[\w.-]+\}?|<[^>]+>|CHANGE_?ME|REPLACE_?ME|YOUR_[\w]+|DUMMY|EXAMPLE|TEST|NONE|NULL)$",
    re.IGNORECASE,
)

PIPE_SHELL_RE = re.compile(
    r"\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:env\s+)?(?:/usr/bin/|/bin/)?(?:ba|da|z|k|a)?sh\b",
    re.IGNORECASE,
)

CHMOD_777_RE = re.compile(
    r"\bchmod\b[^;&|\n]*(?:\s0?777\b|\s[augo]*a\+rwx\b|\so\+w\b)",
    re.IGNORECASE,
)

SUDO_SUID_RE = re.compile(
    r"(?:\b(?:sudo|su)\s+|\b(?:apt-get|apt|apk|yum|dnf)\s+(?:-[a-zA-Z]+\s+)*install\b[^;&|\n]*\bsudo\b|"
    r"\bchmod\b[^;&|\n]*(?:\s[ug]?\+s\b|\s[246][0-7]{3}\b))",
    re.IGNORECASE,
)

TLS_BYPASS_RE = re.compile(
    r"(?:\bcurl\b[^;&|\n]*(?:\s-[a-zA-Z]*k\b|\s--insecure\b)|"
    r"\bwget\b[^;&|\n]*--no-check-certificate\b|"
    r"\bpip3?\b[^;&|\n]*--trusted-host\b|"
    r"\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*0\b|"
    r"\bGIT_SSL_NO_VERIFY\s*=\s*(?:true|1)\b|"
    r"\bPYTHONHTTPSVERIFY\s*=\s*0\b)",
    re.IGNORECASE,
)

INLINE_IGNORE_RE = re.compile(
    r"#\s*remmap-container-audit:\s*ignore\s+([A-Z0-9,\s]+)", re.IGNORECASE
)


@dataclass
class Finding:
    rule_id: str
    file: str
    line: int
    message: str
    severity: str = ""
    title: str = ""
    remediation: str = ""
    reference: str = ""
    snippet: str = ""

    def __post_init__(self) -> None:
        rule = RULES_BY_ID[self.rule_id]
        if not self.severity:
            self.severity = rule.severity
        if not self.title:
            self.title = rule.title
        if not self.remediation:
            self.remediation = rule.remediation
        if not self.reference:
            self.reference = rule.reference

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "title": self.title,
            "file": self.file,
            "line": self.line,
            "message": self.message,
            "reference": self.reference,
            "remediation": self.remediation,
            "snippet": self.snippet,
        }


@dataclass
class AuditResult:
    files_scanned: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    def count_by_severity(self) -> dict[str, int]:
        counts = {k: 0 for k in SEVERITY_ORDER}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts


def _extract_inline_ignores(lines: list[str]) -> dict[int, set[str]]:
    ignores: dict[int, set[str]] = {}
    for idx, line in enumerate(lines, start=1):
        m = INLINE_IGNORE_RE.search(line)
        if m:
            ids = {tok.strip().upper() for tok in re.split(r"[,\s]+", m.group(1)) if tok.strip()}
            ignores.setdefault(idx, set()).update(ids)
            ignores.setdefault(idx + 1, set()).update(ids)
    return ignores


def _is_secret_assignment(key: str, val: str) -> bool:
    v = val.strip().strip('"').strip("'")
    if not v or PLACEHOLDER_RE.match(v):
        return False
    if SECRET_VALUE_RE.search(v):
        return True
    if SECRET_KEY_RE.search(key) and len(v) >= 6:
        if v.startswith("$") and ("{" in v or " " not in v):
            return False
        return True
    return False


def _parse_dockerfile_instructions(text: str) -> list[tuple[int, str, str]]:
    """Parse Dockerfile into list of (start_line, INSTRUCTION_UPPER, args_str)."""
    raw_lines = text.splitlines()
    escape_char = "\\"
    if raw_lines and raw_lines[0].strip().lower().startswith("# escape="):
        esc = raw_lines[0].strip().split("=", 1)[1].strip()
        if esc:
            escape_char = esc[0]

    instructions: list[tuple[int, str, str]] = []
    i = 0
    n = len(raw_lines)
    while i < n:
        line = raw_lines[i]
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        start_line = i + 1
        buf = stripped
        while buf.endswith(escape_char) and i + 1 < n:
            buf = buf[:-1].rstrip() + " "
            i += 1
            while i < n and (not raw_lines[i].strip() or raw_lines[i].strip().startswith("#")):
                i += 1
            if i < n:
                buf += raw_lines[i].strip()
        parts = buf.split(None, 1)
        instr = parts[0].upper()
        args = parts[1].strip() if len(parts) > 1 else ""
        instructions.append((start_line, instr, args))
        i += 1
    return instructions


def _check_image_ref(image: str, file_path: str, line: int, stage_names: set[str]) -> list[Finding]:
    findings: list[Finding] = []
    img = image.strip()
    if not img or img.lower() == "scratch" or img.lower() in stage_names:
        return findings
    if img.startswith("$"):
        return findings

    has_digest = "@sha256:" in img
    base_part = img.split("@", 1)[0]
    last_segment = base_part.rsplit("/", 1)[-1]
    if ":" not in last_segment:
        if not has_digest:
            findings.append(
                Finding(
                    rule_id="CTR002",
                    file=file_path,
                    line=line,
                    message=f"Image '{img}' has no explicit version tag (implicitly ':latest').",
                    snippet=img,
                )
            )
    else:
        tag = last_segment.split(":", 1)[1]
        if tag.lower() == "latest":
            findings.append(
                Finding(
                    rule_id="CTR002",
                    file=file_path,
                    line=line,
                    message=f"Image '{img}' uses mutable ':latest' tag.",
                    snippet=img,
                )
            )

    if not has_digest:
        findings.append(
            Finding(
                rule_id="CTR003",
                file=file_path,
                line=line,
                message=f"Image '{img}' is not pinned by an immutable @sha256 digest.",
                snippet=img,
            )
        )
    return findings


def _check_package_hygiene(args: str, file_path: str, line: int) -> list[Finding]:
    findings: list[Finding] = []
    low = args.lower()

    if re.search(r"\bapt-get\s+(?:-[a-zA-Z]+\s+)*install\b", low):
        if "/var/lib/apt/lists" not in low and "apt-get clean" not in low:
            findings.append(
                Finding(
                    rule_id="CTR022",
                    file=file_path,
                    line=line,
                    message="apt-get install without cleaning /var/lib/apt/lists/* in the same RUN layer.",
                    snippet=args[:120],
                )
            )
    if re.search(r"\bapk\s+add\b", low) and "--no-cache" not in low and "/var/cache/apk" not in low:
        findings.append(
            Finding(
                rule_id="CTR022",
                file=file_path,
                line=line,
                message="apk add used without --no-cache or cache cleanup.",
                snippet=args[:120],
            )
        )
    if re.search(r"\bpip3?\s+install\b", low) and "--no-cache-dir" not in low:
        findings.append(
            Finding(
                rule_id="CTR022",
                file=file_path,
                line=line,
                message="pip install used without --no-cache-dir.",
                snippet=args[:120],
            )
        )

    for m in re.finditer(r"\bpip3?\s+install\b([^;&|\n]*)", args):
        seg = m.group(1)
        if re.search(r"(?:-r|--requirement|-e|--editable)\b", seg) or " ." in seg or seg.strip() == ".":
            continue
        flag_with_arg = {"-i", "--index-url", "--extra-index-url", "--trusted-host", "-f", "--find-links", "-c", "--constraint", "-t", "--target", "--platform", "--python-version", "--prefix", "--root", "--src"}
        raw_toks = seg.split()
        tokens = []
        skip_next = False
        for t in raw_toks:
            if skip_next:
                skip_next = False
                continue
            if t in flag_with_arg:
                skip_next = True
                continue
            if t.startswith("-"):
                continue
            tokens.append(t)
        unpinned = [
            t
            for t in tokens
            if not any(op in t for op in ("==", "===", "@", ".whl", ".tar.gz", "git+"))
            and re.match(r"^[A-Za-z0-9_.\-\[\]]+$", t)
        ]
        if unpinned:
            findings.append(
                Finding(
                    rule_id="CTR023",
                    file=file_path,
                    line=line,
                    message=f"Unpinned pip package(s) in RUN: {', '.join(unpinned[:5])}.",
                    snippet=args[:120],
                )
            )
            break

    for m in re.finditer(r"\bnpm\s+install\b([^;&|\n]*)", args):
        seg = m.group(1)
        tokens = [t for t in seg.split() if not t.startswith("-")]
        if not tokens:
            continue
        unpinned = [t for t in tokens if "@" not in t.lstrip("@")]
        if unpinned:
            findings.append(
                Finding(
                    rule_id="CTR023",
                    file=file_path,
                    line=line,
                    message=f"Unpinned npm package(s) in RUN: {', '.join(unpinned[:5])}.",
                    snippet=args[:120],
                )
            )
            break

    return findings


def audit_dockerfile(text: str, file_path: str) -> list[Finding]:
    lines = text.splitlines()
    ignores = _extract_inline_ignores(lines)
    instructions = _parse_dockerfile_instructions(text)
    findings: list[Finding] = []

    stages: list[dict[str, Any]] = []
    stage_names: set[str] = set()
    current_stage: dict[str, Any] | None = None

    for line_no, instr, args in instructions:
        if instr == "FROM":
            tokens = [t for t in args.split() if not t.startswith("--")]
            img = tokens[0] if tokens else ""
            alias = None
            if len(tokens) >= 3 and tokens[1].upper() == "AS":
                alias = tokens[2].lower()
            findings.extend(_check_image_ref(img, file_path, line_no, stage_names))
            if alias:
                stage_names.add(alias)
            current_stage = {
                "from_line": line_no,
                "image": img,
                "user": None,
                "user_line": line_no,
                "has_healthcheck": False,
                "healthcheck_none": False,
                "healthcheck_line": line_no,
            }
            stages.append(current_stage)
            continue

        if current_stage is None:
            continue

        if instr == "USER":
            user_val = args.split()[0] if args else ""
            current_stage["user"] = user_val
            current_stage["user_line"] = line_no

        elif instr == "HEALTHCHECK":
            if args.strip().upper().startswith("NONE"):
                current_stage["healthcheck_none"] = True
                current_stage["healthcheck_line"] = line_no
            else:
                current_stage["has_healthcheck"] = True

        elif instr in ("ENV", "ARG"):
            if "=" in args:
                for m in re.finditer(r"""([A-Za-z_][A-Za-z0-9_]*)=((?:"[^"]*"|'[^']*'|[^\s]+))""", args):
                    k, v = m.group(1), m.group(2)
                    if _is_secret_assignment(k, v):
                        findings.append(
                            Finding(
                                rule_id="CTR005",
                                file=file_path,
                                line=line_no,
                                message=f"Potential hardcoded secret in {instr} '{k}'.",
                                snippet=f"{instr} {k}=***",
                            )
                        )
                    if k.upper() in ("NODE_TLS_REJECT_UNAUTHORIZED", "PYTHONHTTPSVERIFY") and v.strip("\"'") == "0":
                        findings.append(
                            Finding(
                                rule_id="CTR021",
                                file=file_path,
                                line=line_no,
                                message=f"TLS certificate verification disabled via {instr} {k}=0.",
                                snippet=f"{instr} {k}={v}",
                            )
                        )
                    if k.upper() == "GIT_SSL_NO_VERIFY" and v.strip("\"'").lower() in ("true", "1"):
                        findings.append(
                            Finding(
                                rule_id="CTR021",
                                file=file_path,
                                line=line_no,
                                message=f"Git TLS verification disabled via {instr} {k}={v}.",
                                snippet=f"{instr} {k}={v}",
                            )
                        )
            else:
                parts = args.split(None, 1)
                if len(parts) == 2:
                    k, v = parts
                    if _is_secret_assignment(k, v):
                        findings.append(
                            Finding(
                                rule_id="CTR005",
                                file=file_path,
                                line=line_no,
                                message=f"Potential hardcoded secret in {instr} '{k}'.",
                                snippet=f"{instr} {k} ***",
                            )
                        )

        elif instr == "RUN":
            if PIPE_SHELL_RE.search(args):
                findings.append(
                    Finding(
                        rule_id="CTR004",
                        file=file_path,
                        line=line_no,
                        message="Remote script downloaded and piped directly to a shell.",
                        snippet=args[:120],
                    )
                )
            if CHMOD_777_RE.search(args):
                findings.append(
                    Finding(
                        rule_id="CTR013",
                        file=file_path,
                        line=line_no,
                        message="World-writable permissions set in RUN instruction.",
                        snippet=args[:120],
                    )
                )
            if SUDO_SUID_RE.search(args):
                findings.append(
                    Finding(
                        rule_id="CTR014",
                        file=file_path,
                        line=line_no,
                        message="sudo/su usage or SUID/SGID permission bit detected in RUN instruction.",
                        snippet=args[:120],
                    )
                )
            if TLS_BYPASS_RE.search(args):
                findings.append(
                    Finding(
                        rule_id="CTR021",
                        file=file_path,
                        line=line_no,
                        message="TLS verification bypass or insecure package source flag in RUN instruction.",
                        snippet=args[:120],
                    )
                )
            findings.extend(_check_package_hygiene(args, file_path, line_no))

        elif instr == "ADD":
            non_flag = [t for t in args.split() if not t.startswith("--")]
            if any(re.match(r"^(?:https?|ftp)://", t, re.IGNORECASE) for t in non_flag[:-1]):
                findings.append(
                    Finding(
                        rule_id="CTR012",
                        file=file_path,
                        line=line_no,
                        message="ADD instruction fetches a remote URL without checksum verification.",
                        snippet=args[:120],
                    )
                )
            if len(non_flag) >= 2 and non_flag[0] in (".", "./"):
                findings.append(
                    Finding(
                        rule_id="CTR024",
                        file=file_path,
                        line=line_no,
                        message="ADD copies entire build context root ('.') into image.",
                        snippet=f"ADD {args[:100]}",
                    )
                )

        elif instr == "COPY":
            if not any(t.startswith("--from=") for t in args.split()):
                non_flag = [t for t in args.split() if not t.startswith("--")]
                if len(non_flag) >= 2 and non_flag[0] in (".", "./"):
                    findings.append(
                        Finding(
                            rule_id="CTR024",
                            file=file_path,
                            line=line_no,
                            message="COPY copies entire build context root ('.') into image.",
                            snippet=f"COPY {args[:100]}",
                        )
                    )

        elif instr == "EXPOSE":
            for tok in args.split():
                port_str = tok.split("/", 1)[0]
                if port_str.isdigit() and int(port_str) in SENSITIVE_PORTS:
                    findings.append(
                        Finding(
                            rule_id="CTR018",
                            file=file_path,
                            line=line_no,
                            message=f"Sensitive administrative port {port_str} exposed via EXPOSE.",
                            snippet=f"EXPOSE {args}",
                        )
                    )

    if stages:
        final = stages[-1]
        user = final["user"]
        if user is None:
            findings.append(
                Finding(
                    rule_id="CTR001",
                    file=file_path,
                    line=final["from_line"],
                    message="Final Dockerfile stage does not set a non-root USER (defaults to root).",
                    snippet=f"FROM {final['image']}",
                )
            )
        else:
            uid_part = user.split(":", 1)[0].strip().lower()
            if uid_part in ("root", "0"):
                findings.append(
                    Finding(
                        rule_id="CTR001",
                        file=file_path,
                        line=final["user_line"],
                        message=f"Final Dockerfile stage explicitly runs as root (USER {user}).",
                        snippet=f"USER {user}",
                    )
                )

        if not final["has_healthcheck"]:
            msg = (
                "Final Dockerfile stage explicitly disables HEALTHCHECK (HEALTHCHECK NONE)."
                if final["healthcheck_none"]
                else "Final Dockerfile stage is missing a HEALTHCHECK instruction."
            )
            findings.append(
                Finding(
                    rule_id="CTR011",
                    file=file_path,
                    line=final["healthcheck_line"],
                    message=msg,
                    snippet=f"FROM {final['image']}",
                )
            )

    return [f for f in findings if f.rule_id not in ignores.get(f.line, set())]


def _extract_port_num(port_spec: Any) -> tuple[int | None, str | None]:
    if isinstance(port_spec, int):
        return port_spec, None
    if isinstance(port_spec, dict):
        target = port_spec.get("target") or port_spec.get("published")
        host_ip = port_spec.get("host_ip")
        try:
            return int(target) if target is not None else None, str(host_ip) if host_ip else None
        except (ValueError, TypeError):
            return None, None
    s = str(port_spec).strip().strip('"').strip("'")
    s_no_proto = s.split("/", 1)[0]
    parts = s_no_proto.split(":")
    if len(parts) == 3:
        bind_ip, _host_p, cont_p = parts
        port_val = cont_p.split("-")[0]
        return (int(port_val) if port_val.isdigit() else None), bind_ip
    if len(parts) == 2:
        _host_p, cont_p = parts
        port_val = cont_p.split("-")[0]
        return (int(port_val) if port_val.isdigit() else None), None
    if len(parts) == 1 and parts[0].isdigit():
        return int(parts[0]), None
    return None, None


def audit_compose(text: str, file_path: str) -> list[Finding]:
    lines = text.splitlines()
    ignores = _extract_inline_ignores(lines)
    data, line_map = parse_yaml_with_lines(text)
    findings: list[Finding] = []

    services = data.get("services")
    if not isinstance(services, dict):
        return findings

    for svc_name, svc in services.items():
        if not isinstance(svc, dict):
            continue
        svc_prefix = f"services.{svc_name}"
        svc_line = line_map.get(svc_prefix, 1)

        image = svc.get("image")
        if isinstance(image, str) and image:
            img_line = line_map.get(f"{svc_prefix}.image", svc_line)
            findings.extend(_check_image_ref(image, file_path, img_line, set()))

        user = svc.get("user")
        if user is not None:
            u_str = str(user).split(":", 1)[0].strip().lower()
            if u_str in ("0", "root"):
                findings.append(
                    Finding(
                        rule_id="CTR001",
                        file=file_path,
                        line=line_map.get(f"{svc_prefix}.user", svc_line),
                        message=f"Service '{svc_name}' explicitly runs as root (user: {user}).",
                        snippet=f"{svc_name}: user: {user}",
                    )
                )

        env = svc.get("environment")
        env_line = line_map.get(f"{svc_prefix}.environment", svc_line)
        env_pairs: list[tuple[str, str, int]] = []
        if isinstance(env, dict):
            for k, v in env.items():
                env_pairs.append((str(k), "" if v is None else str(v), line_map.get(f"{svc_prefix}.environment.{k}", env_line)))
        elif isinstance(env, list):
            for idx, item in enumerate(env):
                s = str(item)
                if "=" in s:
                    k, v = s.split("=", 1)
                    env_pairs.append((k.strip(), v.strip(), line_map.get(f"{svc_prefix}.environment[{idx}]", env_line)))
        for k, v, eline in env_pairs:
            if _is_secret_assignment(k, v):
                findings.append(
                    Finding(
                        rule_id="CTR005",
                        file=file_path,
                        line=eline,
                        message=f"Service '{svc_name}' has hardcoded secret in environment variable '{k}'.",
                        snippet=f"{svc_name}: {k}=***",
                    )
                )
            if k.upper() in ("NODE_TLS_REJECT_UNAUTHORIZED", "PYTHONHTTPSVERIFY") and v == "0":
                findings.append(
                    Finding(
                        rule_id="CTR021",
                        file=file_path,
                        line=eline,
                        message=f"Service '{svc_name}' disables TLS verification via {k}=0.",
                        snippet=f"{svc_name}: {k}=0",
                    )
                )

        if svc.get("privileged") is True:
            findings.append(
                Finding(
                    rule_id="CTR006",
                    file=file_path,
                    line=line_map.get(f"{svc_prefix}.privileged", svc_line),
                    message=f"Service '{svc_name}' runs in privileged mode (privileged: true).",
                    snippet=f"{svc_name}: privileged: true",
                )
            )

        cap_add = svc.get("cap_add")
        if isinstance(cap_add, list):
            cap_line = line_map.get(f"{svc_prefix}.cap_add", svc_line)
            for idx, cap in enumerate(cap_add):
                c_up = str(cap).strip().upper()
                if c_up in DANGEROUS_CAPS:
                    findings.append(
                        Finding(
                            rule_id="CTR007",
                            file=file_path,
                            line=line_map.get(f"{svc_prefix}.cap_add[{idx}]", cap_line),
                            message=f"Service '{svc_name}' adds dangerous Linux capability '{c_up}'.",
                            snippet=f"{svc_name}: cap_add: {c_up}",
                        )
                    )

        cap_drop = svc.get("cap_drop")
        dropped_all = isinstance(cap_drop, list) and any(
            str(c).strip().upper() in ("ALL", "CAP_ALL") for c in cap_drop
        )
        if not dropped_all:
            findings.append(
                Finding(
                    rule_id="CTR008",
                    file=file_path,
                    line=svc_line,
                    message=f"Service '{svc_name}' does not drop all Linux capabilities (cap_drop: [ALL]).",
                    snippet=f"service: {svc_name}",
                )
            )

        for ns_key in ("network_mode", "pid", "ipc", "uts", "userns_mode"):
            val = svc.get(ns_key)
            if isinstance(val, str) and val.strip().lower() == "host":
                findings.append(
                    Finding(
                        rule_id="CTR009",
                        file=file_path,
                        line=line_map.get(f"{svc_prefix}.{ns_key}", svc_line),
                        message=f"Service '{svc_name}' shares host namespace via {ns_key}: host.",
                        snippet=f"{svc_name}: {ns_key}: host",
                    )
                )

        volumes = svc.get("volumes")
        if isinstance(volumes, list):
            vol_line = line_map.get(f"{svc_prefix}.volumes", svc_line)
            for idx, vol in enumerate(volumes):
                vol_str = vol.get("source", "") if isinstance(vol, dict) else str(vol)
                for sock in SOCKET_PATTERNS:
                    if sock in vol_str:
                        findings.append(
                            Finding(
                                rule_id="CTR010",
                                file=file_path,
                                line=line_map.get(f"{svc_prefix}.volumes[{idx}]", vol_line),
                                message=f"Service '{svc_name}' mounts container runtime socket ({sock}).",
                                snippet=f"{svc_name}: {vol_str}",
                            )
                        )
                        break

        hc = svc.get("healthcheck")
        if not hc or (isinstance(hc, dict) and hc.get("disable") is True):
            findings.append(
                Finding(
                    rule_id="CTR011",
                    file=file_path,
                    line=svc_line,
                    message=f"Service '{svc_name}' has no active healthcheck configured.",
                    snippet=f"service: {svc_name}",
                )
            )

        if svc.get("read_only") is not True:
            findings.append(
                Finding(
                    rule_id="CTR015",
                    file=file_path,
                    line=svc_line,
                    message=f"Service '{svc_name}' does not set read_only: true for root filesystem.",
                    snippet=f"service: {svc_name}",
                )
            )

        sec_opt = svc.get("security_opt")
        sec_opts = [str(x).strip().lower() for x in sec_opt] if isinstance(sec_opt, list) else []
        sec_line = line_map.get(f"{svc_prefix}.security_opt", svc_line)

        has_nnp = any(o in ("no-new-privileges:true", "no-new-privileges=true") for o in sec_opts)
        if not has_nnp:
            findings.append(
                Finding(
                    rule_id="CTR016",
                    file=file_path,
                    line=sec_line,
                    message=f"Service '{svc_name}' does not enable 'no-new-privileges:true' in security_opt.",
                    snippet=f"service: {svc_name}",
                )
            )

        for idx, opt in enumerate(sec_opts):
            if any(
                bad in opt
                for bad in (
                    "seccomp:unconfined",
                    "seccomp=unconfined",
                    "apparmor:unconfined",
                    "apparmor=unconfined",
                    "label:disable",
                    "label=disable",
                )
            ):
                findings.append(
                    Finding(
                        rule_id="CTR017",
                        file=file_path,
                        line=line_map.get(f"{svc_prefix}.security_opt[{idx}]", sec_line),
                        message=f"Service '{svc_name}' disables kernel confinement via '{opt}'.",
                        snippet=f"{svc_name}: {opt}",
                    )
                )

        ports = svc.get("ports")
        if isinstance(ports, list):
            p_line = line_map.get(f"{svc_prefix}.ports", svc_line)
            for idx, p in enumerate(ports):
                pnum, bind_ip = _extract_port_num(p)
                item_line = line_map.get(f"{svc_prefix}.ports[{idx}]", p_line)
                if pnum in SENSITIVE_PORTS:
                    findings.append(
                        Finding(
                            rule_id="CTR018",
                            file=file_path,
                            line=item_line,
                            message=f"Service '{svc_name}' publishes sensitive administrative port {pnum}.",
                            snippet=f"{svc_name}: port {p}",
                        )
                    )
                if bind_ip is None or bind_ip in ("0.0.0.0", "::", "*"):
                    findings.append(
                        Finding(
                            rule_id="CTR019",
                            file=file_path,
                            line=item_line,
                            message=f"Service '{svc_name}' publishes port '{p}' on all interfaces (0.0.0.0).",
                            snippet=f"{svc_name}: port {p}",
                        )
                    )

        deploy = svc.get("deploy") if isinstance(svc.get("deploy"), dict) else {}
        resources = deploy.get("resources") if isinstance(deploy.get("resources"), dict) else {}
        limits = resources.get("limits") if isinstance(resources.get("limits"), dict) else {}
        has_mem = bool(svc.get("mem_limit") or limits.get("memory"))
        has_cpu = bool(svc.get("cpus") or limits.get("cpus"))
        if not (has_mem and has_cpu):
            findings.append(
                Finding(
                    rule_id="CTR020",
                    file=file_path,
                    line=svc_line,
                    message=f"Service '{svc_name}' is missing memory and/or CPU resource limits.",
                    snippet=f"service: {svc_name}",
                )
            )

    return [f for f in findings if f.rule_id not in ignores.get(f.line, set())]


def audit_oci_json(text: str, file_path: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return findings
    if not isinstance(data, dict):
        return findings
    if "ociVersion" not in data and not ("process" in data and "linux" in data):
        return findings

    proc = data.get("process") if isinstance(data.get("process"), dict) else {}
    user = proc.get("user") if isinstance(proc.get("user"), dict) else {}
    if user.get("uid", 0) == 0:
        findings.append(
            Finding(
                rule_id="CTR001",
                file=file_path,
                line=1,
                message="OCI runtime config runs process as UID 0 (root).",
                snippet="process.user.uid = 0",
            )
        )

    if proc.get("noNewPrivileges") is not True:
        findings.append(
            Finding(
                rule_id="CTR016",
                file=file_path,
                line=1,
                message="OCI runtime config does not enable process.noNewPrivileges.",
                snippet="process.noNewPrivileges != true",
            )
        )

    caps = proc.get("capabilities") if isinstance(proc.get("capabilities"), dict) else {}
    seen_caps: set[str] = set()
    for cap_set in ("bounding", "effective", "permitted", "ambient"):
        vals = caps.get(cap_set)
        if isinstance(vals, list):
            for c in vals:
                cu = str(c).upper()
                if cu in DANGEROUS_CAPS and cu not in seen_caps:
                    seen_caps.add(cu)
                    findings.append(
                        Finding(
                            rule_id="CTR007",
                            file=file_path,
                            line=1,
                            message=f"OCI runtime config grants dangerous capability '{cu}'.",
                            snippet=f"process.capabilities.{cap_set}: {cu}",
                        )
                    )

    root = data.get("root") if isinstance(data.get("root"), dict) else {}
    if root.get("readonly") is not True:
        findings.append(
            Finding(
                rule_id="CTR015",
                file=file_path,
                line=1,
                message="OCI runtime config does not set root.readonly: true.",
                snippet="root.readonly != true",
            )
        )

    mounts = data.get("mounts")
    if isinstance(mounts, list):
        for m in mounts:
            if isinstance(m, dict):
                src = str(m.get("source", ""))
                if any(s in src for s in SOCKET_PATTERNS):
                    findings.append(
                        Finding(
                            rule_id="CTR010",
                            file=file_path,
                            line=1,
                            message=f"OCI runtime config mounts runtime socket '{src}'.",
                            snippet=src,
                        )
                    )

    linux = data.get("linux") if isinstance(data.get("linux"), dict) else {}
    if "seccomp" not in linux or linux.get("seccomp") is None:
        findings.append(
            Finding(
                rule_id="CTR017",
                file=file_path,
                line=1,
                message="OCI runtime config omits linux.seccomp syscall filter profile.",
                snippet="linux.seccomp missing",
            )
        )

    apparmor = proc.get("apparmorProfile")
    if isinstance(apparmor, str) and apparmor.lower() == "unconfined":
        findings.append(
            Finding(
                rule_id="CTR017",
                file=file_path,
                line=1,
                message="OCI runtime config sets process.apparmorProfile to 'unconfined'.",
                snippet="apparmorProfile: unconfined",
            )
        )

    resources = linux.get("resources") if isinstance(linux.get("resources"), dict) else {}
    mem = resources.get("memory") if isinstance(resources.get("memory"), dict) else {}
    if not mem.get("limit"):
        findings.append(
            Finding(
                rule_id="CTR020",
                file=file_path,
                line=1,
                message="OCI runtime config does not set linux.resources.memory.limit.",
                snippet="linux.resources.memory.limit missing",
            )
        )

    env_list = proc.get("env")
    if isinstance(env_list, list):
        for item in env_list:
            s = str(item)
            if "=" in s:
                k, v = s.split("=", 1)
                if _is_secret_assignment(k, v):
                    findings.append(
                        Finding(
                            rule_id="CTR005",
                            file=file_path,
                            line=1,
                            message=f"OCI runtime config contains potential hardcoded secret in env '{k}'.",
                            snippet=f"{k}=***",
                        )
                    )

    return findings


def detect_file_type(path: Path) -> str | None:
    name = path.name.lower()
    if (
        name == "dockerfile"
        or name.startswith("dockerfile.")
        or name.endswith(".dockerfile")
        or name == "containerfile"
        or name.startswith("containerfile.")
        or name.endswith(".containerfile")
    ):
        return "dockerfile"
    if (
        (name.startswith("docker-compose") or name.startswith("compose"))
        and (name.endswith(".yml") or name.endswith(".yaml"))
    ):
        return "compose"
    if name == "config.json" or name.endswith(".oci.json") or name.endswith(".container.json"):
        return "oci"
    return None


def collect_targets(paths: list[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    skip_dirs = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}
    for raw in paths:
        p = Path(raw)
        if p.is_file():
            ftype = detect_file_type(p)
            if ftype is None:
                try:
                    head = p.read_text(encoding="utf-8", errors="replace")[:2048]
                except OSError:
                    continue
                if head.lstrip().startswith("{"):
                    ftype = "oci"
                elif re.search(r"^\s*FROM\s+", head, re.MULTILINE | re.IGNORECASE):
                    ftype = "dockerfile"
                elif re.search(r"^\s*services\s*:", head, re.MULTILINE):
                    ftype = "compose"
            if ftype:
                targets.append((p, ftype))
        elif p.is_dir():
            for root, dirs, files in os.walk(p):
                dirs[:] = sorted(d for d in dirs if d not in skip_dirs)
                for fname in sorted(files):
                    fp = Path(root) / fname
                    ftype = detect_file_type(fp)
                    if ftype:
                        targets.append((fp, ftype))
    return targets


def audit_paths(paths: list[str], ignore_rules: set[str] | None = None) -> AuditResult:
    ignore_set = {r.strip().upper() for r in (ignore_rules or set()) if r.strip()}
    result = AuditResult()
    for fp, ftype in collect_targets(paths):
        try:
            text = fp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        display = str(fp)
        result.files_scanned.append(display)
        if ftype == "dockerfile":
            found = audit_dockerfile(text, display)
        elif ftype == "compose":
            found = audit_compose(text, display)
        elif ftype == "oci":
            found = audit_oci_json(text, display)
        else:
            found = []
        result.findings.extend(f for f in found if f.rule_id not in ignore_set)

    result.findings.sort(
        key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.file, f.line, f.rule_id)
    )
    return result
