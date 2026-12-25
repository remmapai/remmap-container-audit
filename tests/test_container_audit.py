"""Unit tests for remmap-container-audit."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from remmap_container_audit.cli import main
from remmap_container_audit.engine import (
    audit_compose,
    audit_dockerfile,
    audit_oci_json,
    audit_paths,
)
from remmap_container_audit.report import format_json, format_sarif
from remmap_container_audit.rules import RULES


class TestContainerAudit(unittest.TestCase):
    def test_rule_catalog_has_24_rules(self) -> None:
        self.assertEqual(len(RULES), 24)
        ids = [r.id for r in RULES]
        self.assertEqual(ids, [f"CTR{i:03d}" for i in range(1, 25)])

    def test_hardened_dockerfile_zero_findings(self) -> None:
        df = Path(__file__).resolve().parent.parent / "examples" / "hardened" / "Dockerfile"
        findings = audit_dockerfile(df.read_text(encoding="utf-8"), str(df))
        self.assertEqual(findings, [])

    def test_hardened_compose_zero_findings(self) -> None:
        cf = Path(__file__).resolve().parent.parent / "examples" / "hardened" / "docker-compose.yml"
        findings = audit_compose(cf.read_text(encoding="utf-8"), str(cf))
        self.assertEqual(findings, [])

    def test_vulnerable_dockerfile_detects_expected_rules(self) -> None:
        df = Path(__file__).resolve().parent.parent / "examples" / "vulnerable" / "Dockerfile"
        findings = audit_dockerfile(df.read_text(encoding="utf-8"), str(df))
        rule_ids = {f.rule_id for f in findings}
        for expected in (
            "CTR001", "CTR002", "CTR003", "CTR004", "CTR005",
            "CTR011", "CTR012", "CTR013", "CTR014", "CTR018",
            "CTR021", "CTR022", "CTR023", "CTR024",
        ):
            self.assertIn(expected, rule_ids, f"Missing expected rule {expected}")

    def test_vulnerable_compose_detects_expected_rules(self) -> None:
        cf = Path(__file__).resolve().parent.parent / "examples" / "vulnerable" / "docker-compose.yml"
        findings = audit_compose(cf.read_text(encoding="utf-8"), str(cf))
        rule_ids = {f.rule_id for f in findings}
        for expected in (
            "CTR002", "CTR003", "CTR005", "CTR006", "CTR007",
            "CTR008", "CTR009", "CTR010", "CTR011", "CTR015",
            "CTR016", "CTR017", "CTR018", "CTR019", "CTR020",
        ):
            self.assertIn(expected, rule_ids, f"Missing expected rule {expected}")

    def test_multistage_dockerfile_ignores_builder_root_and_stage_alias(self) -> None:
        text = """
FROM golang:1.23.4@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa AS builder
WORKDIR /src
COPY go.mod ./

FROM builder AS final
USER 65532:65532
HEALTHCHECK CMD ["/bin/true"]
"""
        findings = audit_dockerfile(text, "Dockerfile")
        self.assertEqual(findings, [])

    def test_from_scratch_exempt_from_tag_and_digest(self) -> None:
        text = """
FROM scratch
USER 1000
HEALTHCHECK CMD ["/app", "--health"]
"""
        findings = audit_dockerfile(text, "Dockerfile")
        self.assertEqual(findings, [])

    def test_explicit_root_user_flagged(self) -> None:
        text = """
FROM alpine:3.20@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
USER root
HEALTHCHECK CMD ["true"]
"""
        findings = audit_dockerfile(text, "Dockerfile")
        self.assertEqual([f.rule_id for f in findings], ["CTR001"])

    def test_inline_ignore_suppresses_rule(self) -> None:
        text = """
# remmap-container-audit: ignore CTR003
FROM python:3.12.8-slim
USER 1000
HEALTHCHECK CMD ["true"]
"""
        findings = audit_dockerfile(text, "Dockerfile")
        self.assertEqual(findings, [])

    def test_oci_runtime_json_vulnerable_and_hardened(self) -> None:
        vuln_oci = json.dumps({
            "ociVersion": "1.0.2",
            "process": {
                "user": {"uid": 0, "gid": 0},
                "noNewPrivileges": False,
                "apparmorProfile": "unconfined",
                "env": ["API_KEY=ghp_1234567890abcdefghij123456"],
                "capabilities": {"bounding": ["CAP_SYS_ADMIN"]},
            },
            "root": {"path": "rootfs", "readonly": False},
            "mounts": [{"source": "/var/run/docker.sock", "destination": "/var/run/docker.sock"}],
            "linux": {"resources": {}},
        })
        findings = audit_oci_json(vuln_oci, "config.json")
        rule_ids = {f.rule_id for f in findings}
        for expected in ("CTR001", "CTR005", "CTR007", "CTR010", "CTR015", "CTR016", "CTR017", "CTR020"):
            self.assertIn(expected, rule_ids)

        hardened_oci = json.dumps({
            "ociVersion": "1.0.2",
            "process": {
                "user": {"uid": 1000, "gid": 1000},
                "noNewPrivileges": True,
                "capabilities": {"bounding": []},
            },
            "root": {"path": "rootfs", "readonly": True},
            "mounts": [],
            "linux": {
                "seccomp": {"defaultAction": "SCMP_ACT_ERRNO"},
                "resources": {"memory": {"limit": 268435456}},
            },
        })
        self.assertEqual(audit_oci_json(hardened_oci, "config.json"), [])

    def test_sarif_210_schema_valid(self) -> None:
        root = Path(__file__).resolve().parent.parent / "examples" / "vulnerable"
        res = audit_paths([str(root)])
        sarif = json.loads(format_sarif(res))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"]), 1)
        driver = sarif["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["name"], "remmap-container-audit")
        self.assertEqual(len(driver["rules"]), 24)
        self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 15)

    def test_json_output_and_ignore_flag(self) -> None:
        root = Path(__file__).resolve().parent.parent / "examples" / "vulnerable"
        res = audit_paths([str(root)], ignore_rules={"CTR001", "CTR002"})
        ids = {f.rule_id for f in res.findings}
        self.assertNotIn("CTR001", ids)
        self.assertNotIn("CTR002", ids)
        parsed = json.loads(format_json(res))
        self.assertEqual(parsed["tool"], "remmap-container-audit")
        self.assertEqual(parsed["summary"]["total"], len(res.findings))

    def test_cli_exit_codes_and_rules_listing(self) -> None:
        hardened = str(Path(__file__).resolve().parent.parent / "examples" / "hardened")
        vuln = str(Path(__file__).resolve().parent.parent / "examples" / "vulnerable")

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--rules"])
        self.assertEqual(rc, 0)
        self.assertIn("CTR001", buf.getvalue())
        self.assertIn("CTR024", buf.getvalue())

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc_pass = main([hardened, "--fail-on", "info"])
        self.assertEqual(rc_pass, 0)

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc_fail = main([vuln, "--fail-on", "high"])
        self.assertEqual(rc_fail, 1)

        with tempfile.TemporaryDirectory() as td:
            out_file = Path(td) / "out.sarif"
            rc_none = main([vuln, "--format", "sarif", "--fail-on", "none", "--output", str(out_file)])
            self.assertEqual(rc_none, 0)
            self.assertEqual(json.loads(out_file.read_text(encoding="utf-8"))["version"], "2.1.0")


if __name__ == "__main__":
    unittest.main()
