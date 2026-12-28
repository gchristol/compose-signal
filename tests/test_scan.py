import unittest

from compose_signal.parser import load_bytes
from compose_signal.scan import scan


def report(yaml):
    return scan(load_bytes(yaml.encode()))


def ids(result):
    return [f.rule_id for f in result.findings]


class ScanTests(unittest.TestCase):
    def test_privileged_host_and_socket(self):
        r = report("""services:
  app:
    image: example/app:1
    privileged: true
    network_mode: host
    pid: host
    ports: ["8080:80"]
    volumes: ["/var/run/docker.sock:/var/run/docker.sock:ro"]
""")
        self.assertTrue({"CS101","CS102","CS103","CS201"}.issubset(ids(r)))

    def test_sensitive_port_mapping_and_loopback(self):
        a = report('services: {db: {image: postgres:16, ports: ["15432:5432"]}}')
        b = report('services: {db: {image: postgres:16, ports: ["127.0.0.1:15432:5432"]}}')
        c = report('services: {db: {image: postgres:16, ports: ["[::1]:15432:5432"]}}')
        self.assertIn("CS104", ids(a))
        self.assertNotIn("CS104", ids(b))
        self.assertNotIn("CS104", ids(c))

    def test_long_syntax_non_loopback_and_dynamic(self):
        r = report("""services:
  db:
    image: postgres:16
    ports:
      - target: 5432
        published: "15432"
        host_ip: "0.0.0.0"
      - target: 6379
""")
        self.assertEqual(ids(r).count("CS104"), 2)

    def test_protocol_and_binding_overlap(self):
        a = report("""services:
  a: {image: nginx:1, ports: ["0.0.0.0:9000-9002:9000-9002"]}
  b: {image: nginx:1, ports: ["127.0.0.1:9001:80"]}
  c: {image: nginx:1, ports: ["127.0.0.1:9001:80/udp"]}
""")
        self.assertEqual(ids(a).count("CS202"), 1)
        b = report("""services:
  a: {image: nginx:1, ports: ["127.0.0.1:9001:80"]}
  b: {image: nginx:1, ports: ["127.0.0.2:9001:80"]}
""")
        self.assertNotIn("CS202", ids(b))

    def test_host_port_optional_ranges_ambiguous(self):
        r = report('services: {a: {image: nginx:1, ports: ["8080:invalid"]}}')
        self.assertFalse(r.complete)
        self.assertIn("CS001", ids(r))

    def test_bind_mounts_and_windows(self):
        r = report(r"""services:
  app:
    image: example/app:1
    volumes:
      - "/:/host:ro"
      - "/etc:/etc-host"
      - type: bind
        source: 'C:\Windows'
        target: /win
      - 'C:\:/rootfs:ro'
      - "./ordinary:/app"
      - data:/data
""")
        self.assertEqual(ids(r).count("CS105"), 4)

    def test_image_registry_port_is_not_tag(self):
        a = report("services: {app: {image: registry.example:5000/app}}")
        b = report("services: {app: {image: registry.example:5000/app:2026.12}}")
        c = report("services: {app: {image: 'app@sha256:" + "a"*64 + "'}}")
        self.assertIn("CS107", ids(a))
        self.assertNotIn("CS107", ids(b))
        self.assertNotIn("CS107", ids(c))

    def test_missing_healthcheck_not_certain_absence(self):
        r = report("services: {app: {image: nginx:1}}")
        f = next(x for x in r.findings if x.rule_id == "CS203")
        self.assertEqual(f.severity, "info")
        self.assertIn("image", f.detail.lower())

    def test_health_dependency_disabled_and_shell_syntax(self):
        r = report("""services:
  app:
    image: app:1
    depends_on:
      db: {condition: service_healthy}
    healthcheck:
      test: ["CMD", "check", "&&", "other"]
  db:
    image: postgres:16
    healthcheck: {disable: true}
""")
        self.assertIn("CS204", ids(r))
        self.assertIn("CS205", ids(r))

    def test_healthy_unspecified_not_false_error(self):
        r = report("""services:
  app:
    image: app:1
    depends_on:
      db: {condition: service_healthy}
  db: {image: postgres:16}
""")
        self.assertIn("CS206", ids(r))
        self.assertNotIn("CS205", ids(r))

    def test_missing_and_cyclic_dependency(self):
        r = report("""services:
  a: {image: app:1, depends_on: [b, missing]}
  b: {image: app:1, depends_on: [a]}
""")
        self.assertIn("CS208", ids(r))
        self.assertIn("CS209", ids(r))

    def test_interpolation_include_extends_partial_not_false_claim(self):
        r = report("""include: [private.yml]
services:
  db:
    extends: {file: no-read.yml, service: base}
    image: "vendor/db:${VERSION:-1}"
    ports: ["${PORT:-5432}:5432"]
    privileged: "${PRIVILEGED}"
""")
        self.assertFalse(r.complete)
        self.assertIn("CS001", ids(r))
        self.assertNotIn("CS101", ids(r))
        self.assertNotIn("CS104", ids(r))

    def test_escaped_interpolation_not_resolved(self):
        r = report('services: {app: {image: app:1, healthcheck: {test: ["CMD-SHELL", "echo $$HOME"]}}}')
        self.assertTrue(r.complete)

    def test_missing_service_definition(self):
        r = report("services: {incomplete: {}}")
        self.assertIn("CS210", ids(r))

    def test_security_opts_and_caps(self):
        r = report("""services:
  app:
    image: app:1
    cap_add: [SYS_ADMIN]
    security_opt: ["seccomp=unconfined"]
""")
        self.assertIn("CS106", ids(r))

    def test_no_input_values_in_report(self):
        r = report("""services:
  SYNTHETIC_PRIVATE_NAME:
    image: private.example/SECRET_SENTINEL:latest
    environment: {TOKEN: NEVER_OUTPUT_SECRET}
    privileged: true
    volumes: ["/etc/SECRET_PATH:/mnt"]
""")
        import json
        out = json.dumps(r.as_dict())
        for value in ("SYNTHETIC_PRIVATE_NAME", "SECRET_SENTINEL", "NEVER_OUTPUT_SECRET", "SECRET_PATH"):
            self.assertNotIn(value, out)

    def test_hardened_fixture_no_error_or_warning(self):
        r = report("""services:
  app:
    image: example/app:2026.12
    ports: ["127.0.0.1:8080:80"]
    healthcheck: {test: ["CMD", "/usr/local/bin/check-ready"]}
    privileged: false
""")
        self.assertTrue(r.complete)
        self.assertFalse([f for f in r.findings if f.severity in ("error","warning")])

    def test_extended_windows_posix_double_slash_and_socket_dot(self):
        r = report(r"""services:
  app:
    image: app:1
    volumes:
      - "//etc:/system"
      - type: bind
        source: '//?/C:/Windows'
        target: /win
      - "/var/run/docker.sock/.:/engine"
      - type: npipe
        source: '//./pipe/docker_engine_linux'
        target: '//./pipe/docker_engine'
""")
        self.assertEqual(ids(r).count("CS105"), 2)
        self.assertEqual(ids(r).count("CS103"), 2)

    def test_relative_windows_parent_traversal_is_unknown(self):
        r = report(r"""services:
  app:
    image: app:1
    volumes: ['..\foo:/data']
""")
        self.assertFalse(r.complete)

    def test_same_service_different_target_collision(self):
        r = report('services: {app: {image: app:1, ports: ["8080:80", "8080:81"]}}')
        self.assertIn("CS202", ids(r))

    def test_constant_success_and_malformed_healthchecks(self):
        r = report("""services:
  a: {image: app:1, healthcheck: {test: ["CMD", "true"]}}
  b: {image: app:1, healthcheck: {test: ["CMD-SHELL", "check", "extra"]}}
  c: {image: app:1, depends_on: {b: {condition: service_healthy}}}
""")
        self.assertEqual(ids(r).count("CS204"), 2)
        self.assertIn("CS206", ids(r))

    def test_mount_inheritance_and_container_sharing_partial(self):
        r = report("""services:
  a: {image: app:1}
  b: {image: app:1, volumes_from: [a], network_mode: "service:a"}
""")
        self.assertFalse(r.complete)

    def test_empty_build_definition_not_missing(self):
        r = report("services: {app: {build: {}}}")
        self.assertNotIn("CS210", ids(r))


if __name__ == "__main__":
    unittest.main()
