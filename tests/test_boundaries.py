import contextlib
import io
import json
import os
import random
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

from compose_signal.cli import main
from compose_signal.model import MAX_FINDINGS
from compose_signal.parser import load_bytes
from compose_signal.scan import MAX_SERVICES, scan


class BoundaryTests(unittest.TestCase):
    def test_only_explicit_file_opened_even_with_external_references(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            selected = root / "compose.yaml"
            selected.write_text("""include: [other.yaml]
services:
  PRIVATE_NAME_SENTINEL:
    image: app:1
    extends: {file: other.yaml, service: app}
    env_file: [.env]
    ports: ["${HOST_PORT}:80"]
""", encoding="utf-8")
            (root / ".env").write_text("HOST_PORT=1234\nSECRET=SYNTHETIC_ENV_VALUE", encoding="utf-8")
            (root / "other.yaml").write_text("services: {app: {privileged: true}}", encoding="utf-8")
            out = io.StringIO()
            real_open = os.open
            with patch("compose_signal.parser.os.open", wraps=real_open) as opened, \
                 patch("pathlib.Path.open", side_effect=AssertionError("No other file reads")), \
                 patch("subprocess.Popen", side_effect=AssertionError("No command execution")), \
                 patch("socket.socket", side_effect=AssertionError("No network access")), \
                 contextlib.redirect_stdout(out):
                status = main([str(selected), "--format", "json"])
            self.assertEqual(status, 2)
            self.assertEqual(opened.call_count, 1)
            self.assertEqual(opened.call_args.args[0], selected)
            result = json.loads(out.getvalue())
            self.assertNotIn("PRIVATE_NAME_SENTINEL", out.getvalue())
            self.assertNotIn("SYNTHETIC_ENV_VALUE", out.getvalue())
            self.assertFalse(result["complete"])
            self.assertNotIn("CS101", [f["rule_id"] for f in result["findings"]])

    def test_bounded_service_and_report_sizes(self):
        large_services = {"services": {f"s{i}": {"image": "app:1"} for i in range(MAX_SERVICES+1)}}
        r = scan(load_bytes(yaml.safe_dump(large_services).encode()))
        self.assertFalse(r.complete)
        many_ports = {"services": {"app": {"image": "app:1", "ports": ["80"] * (MAX_FINDINGS+30)}}}
        r = scan(load_bytes(yaml.safe_dump(many_ports).encode()))
        self.assertFalse(r.complete)
        self.assertLessEqual(len(r.findings), MAX_FINDINGS+1)

    def test_malformed_field_shapes_are_bounded_and_redacted(self):
        rng = random.Random(20261228)
        atoms = [None, True, False, 7, "INTERNAL_SENTINEL", "${PRIVATE_SENTINEL}", [], {}, ["CMD", "CHECK"], {"bad": ["x"]}]
        fields = ["image", "build", "privileged", "pid", "ipc", "network_mode", "ports",
                  "healthcheck", "devices", "volumes", "volumes_from", "depends_on",
                  "cap_add", "security_opt", "provider", "extends"]
        for _ in range(200):
            service = {field: rng.choice(atoms) for field in rng.sample(fields, 6)}
            data = {"services": {"APP_PRIVATE_SENTINEL": service, "helper": {"image": "app:1"}}}
            doc = load_bytes(yaml.safe_dump(data).encode())
            r = scan(doc)
            output = json.dumps(r.as_dict())
            self.assertNotIn("SENTINEL", output)
            self.assertIn(r.exit_code(), (0, 1, 2))


if __name__ == "__main__":
    unittest.main()
