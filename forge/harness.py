"""Run events through a throwaway Wazuh manager with the compiled rules loaded."""

from __future__ import annotations

import json
import re
import subprocess
import tempfile
import time
from pathlib import Path

IMAGE = "wazuh/wazuh-manager:4.14.11"
SOCKET = "/var/ossec/queue/sockets/logtest"
RULE_RE = re.compile(r"\*\*Phase 3: Completed filtering \(rules\)\.\s*\n\s*id: '(\d+)'\s*\n\s*level: '(\d+)'")


def _docker(*args, **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], check=False, text=True, capture_output=True, **kwargs)


class WazuhManager:
    def __init__(self, rules_xml: str, name: str = "forge-wazuh-test"):
        self.name = name
        self.rules_xml = rules_xml
        self._dir = tempfile.TemporaryDirectory(prefix="forge-")

    def __enter__(self) -> WazuhManager:
        path = Path(self._dir.name) / "sigma_rules.xml"
        path.write_text(self.rules_xml)
        path.chmod(0o644)
        _docker("rm", "-f", self.name)
        run = _docker(
            "run", "-d", "--name", self.name, "--network", "none",
            "-v", f"{path}:/wazuh-config-mount/etc/rules/sigma_rules.xml:ro", IMAGE,
        )  # fmt: skip
        if run.returncode != 0:
            raise RuntimeError(run.stderr.strip())
        for _ in range(90):
            if _docker("exec", self.name, "test", "-S", SOCKET).returncode == 0:
                break
            time.sleep(2)
        else:
            raise RuntimeError("wazuh-logtest never came up:\n" + _docker("logs", "--tail", "30", self.name).stdout)
        errors = _docker("exec", self.name, "grep", "-E", "ERROR|CRITICAL", "/var/ossec/logs/ossec.log").stdout
        rule_errors = [line for line in errors.splitlines() if "rule" in line.lower() or "regex" in line.lower()]
        if rule_errors:
            raise RuntimeError("Wazuh rejected the compiled rules:\n" + "\n".join(rule_errors[-10:]))
        return self

    def __exit__(self, *exc):
        _docker("rm", "-f", self.name)
        self._dir.cleanup()

    def classify(self, events: list[dict], location: str) -> list[tuple[int, int] | None]:
        """Return the (rule id, level) Wazuh assigns to each event, in order."""
        results: list[tuple[int, int] | None] = []
        for start in range(0, len(events), 200):
            batch = events[start : start + 200]
            payload = "".join(json.dumps(e, separators=(",", ":")) + "\n" for e in batch)
            out = _docker("exec", "-i", self.name, "/var/ossec/bin/wazuh-logtest", "-l", location, input=payload)
            # wazuh-logtest writes its results to stderr when stdin is not a terminal.
            blocks = (out.stdout + out.stderr).split("**Phase 1: Completed pre-decoding.")[1:]
            if len(blocks) != len(batch):
                raise RuntimeError(f"logtest returned {len(blocks)} results for {len(batch)} events")
            for block in blocks:
                m = RULE_RE.search("**Phase 3" + block.split("**Phase 3", 1)[1]) if "**Phase 3" in block else None
                results.append((int(m.group(1)), int(m.group(2))) if m else None)
        return results
