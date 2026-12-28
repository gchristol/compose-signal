import os
import tempfile
import unittest
from pathlib import Path

from compose_signal.parser import MAX_BYTES, MAX_ALIASES, MAX_DEPTH, InputError, load_bytes, load_path


class ParserTests(unittest.TestCase):
    def test_explicit_yaml_has_lines_and_safe_values(self):
        doc = load_bytes(b"services:\n  app:\n    image: nginx:1.28\n    privileged: true\n    ports: [80]\n")
        self.assertEqual(doc.data["services"]["app"]["image"], "nginx:1.28")
        self.assertIs(doc.data["services"]["app"]["privileged"], True)
        self.assertEqual(doc.line(("services", "app", "image")), 3)
        self.assertEqual(doc.line(("services", "app", "missing")), 2)

    def test_anchor_merge_and_precedence(self):
        doc = load_bytes(b"x-a: &a {image: nginx:1.28, privileged: true}\nservices:\n  app:\n    <<: *a\n    privileged: false\n")
        self.assertEqual(doc.data["services"]["app"]["image"], "nginx:1.28")
        self.assertIs(doc.data["services"]["app"]["privileged"], False)

    def test_duplicate_mapping_key_rejected(self):
        with self.assertRaises(InputError) as c:
            load_bytes(b"services: {app: {image: a, image: b}}")
        self.assertEqual(c.exception.code, "duplicate-key")

    def test_recursive_alias_rejected(self):
        with self.assertRaises(InputError) as c:
            load_bytes(b"services: &loop {app: *loop}")
        self.assertEqual(c.exception.code, "recursive-alias")

    def test_alias_limit(self):
        raw = b"x-a: &a hello\nservices: {app: {image: [" + b",".join([b"*a"] * (MAX_ALIASES+1)) + b"]}}"
        with self.assertRaises(InputError) as c:
            load_bytes(raw)
        self.assertEqual(c.exception.code, "alias-limit")

    def test_expansion_limit(self):
        raw = b"x-a: &a [" + b",".join([b"x"] * 700) + b"]\nservices: {app: {image: [" + b",".join([b"*a"] * 32) + b"]}}"
        with self.assertRaises(InputError) as c:
            load_bytes(raw)
        self.assertEqual(c.exception.code, "node-limit")

    def test_depth_limit(self):
        with self.assertRaises(InputError) as c:
            load_bytes(b"services: " + b"[" * (MAX_DEPTH+1) + b"x" + b"]" * (MAX_DEPTH+1))
        self.assertEqual(c.exception.code, "depth-limit")

    def test_size_limit(self):
        with self.assertRaises(InputError) as c:
            load_bytes(b"x" * (MAX_BYTES+1))
        self.assertEqual(c.exception.code, "size-limit")

    def test_unknown_tag_is_not_executed(self):
        with self.assertRaises(InputError) as c:
            load_bytes(b"services: !!python/object/apply:os.system ['SYNTHETIC_DO_NOT_EXECUTE']")
        self.assertEqual(c.exception.code, "unsupported-tag")
        self.assertNotIn("SYNTHETIC", str(c.exception))

    def test_compose_custom_tag_requires_explicit_coverage(self):
        with self.assertRaises(InputError) as c:
            load_bytes(b"services: {app: {ports: !reset []}}")
        self.assertEqual(c.exception.code, "unsupported-tag")

    def test_multiple_documents(self):
        with self.assertRaises(InputError) as c:
            load_bytes(b"services: {}\n---\nservices: {}")
        self.assertEqual(c.exception.code, "multiple-documents")

    def test_error_does_not_include_raw_yaml(self):
        with self.assertRaises(InputError) as c:
            load_bytes(b"services: [SYNTHETIC_PRIVATE_SENTINEL")
        self.assertNotIn("SYNTHETIC", str(c.exception))

    def test_only_regular_file_and_no_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "compose.yaml"
            p.write_bytes(b"services: {}\n")
            self.assertEqual(load_path(p).data, {"services": {}})
            with self.assertRaises(InputError):
                load_path(Path(tmp))
            with self.assertRaises(InputError):
                load_path(Path(tmp) / "missing")
            link = Path(tmp) / "link.yaml"
            try:
                link.symlink_to(p)
            except (OSError, NotImplementedError):
                self.skipTest("Symlinks not permitted on this host")
            with self.assertRaises(InputError):
                load_path(link)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX FIFO only")
    def test_fifo_rejected_without_blocking(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "pipe"
            os.mkfifo(p)
            with self.assertRaises(InputError):
                load_path(p)

    def test_ambiguous_yaml_base60_scalar_rejected(self):
        with self.assertRaises(InputError) as c:
            load_bytes(b"services: {app: {ports: [12:34]}}")
        self.assertEqual(c.exception.code, "ambiguous-scalar")


if __name__ == "__main__":
    unittest.main()
