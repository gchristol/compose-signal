"""CI configuration regression: parse the actual committed workflow."""
import unittest
from pathlib import Path

import yaml


class WorkflowTests(unittest.TestCase):
    def test_workflow_parses_and_matrix_is_read_only(self):
        workflow = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "ci.yml"
        # Use BaseLoader so the GitHub Actions 'on' field remains a literal string,
        # avoiding YAML 1.1's legacy boolean interpretation.
        data = yaml.load(workflow.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
        self.assertEqual(set(data["on"]), {"push", "pull_request"})
        self.assertEqual(data["permissions"], {"contents": "read"})
        job = data["jobs"]["tests"]
        self.assertEqual(job["strategy"]["matrix"]["os"], ["ubuntu-latest", "windows-latest"])
        self.assertEqual(job["strategy"]["matrix"]["python"], ["3.11", "3.14"])
        steps = job["steps"]
        for step in steps:
            if "uses" in step:
                self.assertRegex(step["uses"], r"^actions/(?:checkout|setup-python)@[0-9a-f]{40}$")
        install = next(s["run"] for s in steps if s.get("name") == "Install verified wheels")
        self.assertIn("--only-binary=:all:", install)
        self.assertIn("--require-hashes", install)
        self.assertIn("requirements.lock", install)


if __name__ == "__main__":
    unittest.main()
