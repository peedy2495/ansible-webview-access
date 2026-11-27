#!/usr/bin/env python3
"""Check role files and credential commands locally; never deploy to a VM."""
import ast
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

import yaml
from jinja2 import Environment

root = Path(__file__).resolve().parents[1]
tasks = yaml.safe_load((root / "tasks/configure.yml").read_text())
assert all(handler.get("become") is True for handler in yaml.safe_load((root / "handlers/main.yml").read_text()))
for filename in root.rglob("*.yml"):
    yaml.safe_load(filename.read_text())
ast.parse((root / "files/agent.py").read_text())
generate = next(task["ansible.builtin.command"] for task in tasks if task["name"].startswith("Generate token"))
assert generate["creates"] == "/etc/libvirt-webcontrol/agent.token"
with tempfile.TemporaryDirectory(prefix="webview-role-test-") as directory:
    temporary = Path(directory)
    token = temporary / "agent.token"
    code = generate["argv"][-1].replace("/etc/libvirt-webcontrol/agent.token", str(token))
    subprocess.run([sys.executable, "-c", code], check=True, capture_output=True)
    original = token.read_bytes()
    assert re.fullmatch(rb"[a-f0-9]{64}\n", original), "Token must be 64 lowercase hex characters followed by a newline"
    assert os.stat(token).st_mode & 0o777 == 0o600
    repeated = subprocess.run([sys.executable, "-c", code], capture_output=True)
    assert repeated.returncode != 0 and token.read_bytes() == original, "Existing tokens must not be replaced"
    environment = Environment()
    for name in ("Generate TLS private key once", "Create or renew self-signed guest certificate"):
        task = next(task for task in tasks if task["name"] == name)
        argv = [environment.from_string(str(argument)).render(webview_access_bind_address="192.0.2.10")
                .replace("/etc/libvirt-webcontrol/", directory + "/") for argument in task["ansible.builtin.command"]["argv"]]
        subprocess.run(argv, check=True, capture_output=True)
    for options in (["-checkip", "192.0.2.10"], ["-checkend", "2592000"]):
        subprocess.run(["openssl", "x509", "-in", str(temporary / "agent.crt"), "-noout", *options], check=True, capture_output=True)
    certificate_key = subprocess.check_output(["openssl", "x509", "-in", str(temporary / "agent.crt"), "-pubkey", "-noout"])
    private_key = subprocess.check_output(["openssl", "pkey", "-in", str(temporary / "agent.key"), "-pubout"])
    assert certificate_key == private_key
unit = Environment().from_string((root / "templates/libvirt-webcontrol-agent.service.j2").read_text()).render(webview_access_port=17890)
assert "--port 17890" in unit
assert "EnvironmentFile=/etc/libvirt-webcontrol/agent.env" in unit
print("Role YAML, Python, token format/preservation, certificate IP/validity/key and service template passed.")
