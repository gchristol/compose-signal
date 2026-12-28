import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from compose_signal.cli import main


class CliTests(unittest.TestCase):
    def execute(self, args, content):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "SYNTHETIC_PRIVATE_FILE.yml"
            path.write_text(content, encoding="utf-8")
            sibling = Path(tmp) / ".env"
            sibling.write_text("PORT=9999\nSECRET=PRIVATE_ENV_SENTINEL\n", encoding="utf-8")
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = main([str(path), *args])
            return code, out.getvalue(), err.getvalue()

    def test_json_schema_and_threshold(self):
        code, out, err = self.execute(["--format","json"], "services: {x: {image: app:1, privileged: true}}")
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        d = json.loads(out)
        self.assertEqual(d["schema_version"], 1)
        self.assertTrue(d["complete"])
        self.assertGreater(d["summary"]["error"], 0)
        self.assertNotIn("SYNTHETIC_PRIVATE_FILE", out)

    def test_warning_does_not_fail_default(self):
        code, out, err = self.execute(["--format","json"], "services: {x: {image: app:latest}}")
        self.assertEqual(code, 0)
        self.assertGreater(json.loads(out)["summary"]["warning"], 0)
        code, _, _ = self.execute(["--fail-on","warning"], "services: {x: {image: app:latest}}")
        self.assertEqual(code, 1)

    def test_incomplete_higher_priority_than_fail_none(self):
        code, out, err = self.execute(["--format","json","--fail-on","none"], 'services: {x: {image: app:1, ports: ["${PORT}:80"]}}')
        self.assertEqual(code, 2)
        self.assertFalse(json.loads(out)["complete"])
        self.assertNotIn("PRIVATE_ENV_SENTINEL", out)

    def test_bad_yaml_error_is_json_and_private(self):
        code, out, err = self.execute(["--format","json"], "services: [PRIVATE_CONTENT_SENTINEL")
        self.assertEqual(code, 2)
        self.assertFalse(json.loads(out)["complete"])
        self.assertNotIn("PRIVATE_CONTENT_SENTINEL", out+err)

    def test_text_actionable_deterministic(self):
        content = "services: {x: {image: app:latest, privileged: true}}"
        a = self.execute([], content)
        b = self.execute([], content)
        self.assertEqual(a, b)
        self.assertIn("CS101", a[1])
        self.assertIn("service #1", a[1])
        self.assertIn("Suggestion:", a[1])

    def test_explain_does_not_need_file(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            result = main(["--explain","CS104","--format","json"])
        self.assertEqual(result, 0)
        self.assertEqual(json.loads(out.getvalue())["rule_id"], "CS104")


if __name__ == "__main__":
    unittest.main()
