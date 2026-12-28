"""Static checks; reads no files, environment, runtime or network."""
from __future__ import annotations

from graphlib import CycleError, TopologicalSorter
from itertools import combinations
from typing import Any

from .model import Finding, MAX_FINDINGS, Report
from .normalize import Binding, as_bool, has_variable, host_overlap, parse_mount, parse_port, risky_bind, socket_path, uncertain_bind
from .parser import Document
from .rules import RULES

MAX_SERVICES = 256
MAX_BINDINGS = 1024

# Container target ports associated with administrative/data-plane protocols.
# This is a heuristic list, not service detection or an assertion of reachability.
SENSITIVE_PORTS = frozenset({22, 1433, 1521, 2181, 2375, 2376, 3306, 3389, 5432, 5672, 5900, 5984, 6379,
                             6443, 8500, 9042, 9200, 9300, 11211, 15672, 27017, 27018})
HIGH_CAPS = {"ALL", "SYS_ADMIN", "SYS_PTRACE", "NET_ADMIN", "SYS_MODULE", "DAC_READ_SEARCH", "SYS_RAWIO", "SYS_BOOT"}


class Scanner:
    def __init__(self, document: Document):
        self.doc = document
        self.report = Report()
        self.services: dict[str, Any] = {}
        self.indices: dict[str, int] = {}
        self.ports: list[tuple[str, tuple[Any, ...], Binding]] = []
        self.health: dict[str, str] = {}
        self.graph: dict[str, set[str]] = {}
        self.external = False
        self._coverage_paths: set[tuple[Any, ...]] = set()
        self._limited = False

    def add(self, rule_id: str, path: tuple[Any, ...], *, detail: str | None = None,
            severity: str | None = None, related: tuple[Any, ...] | None = None) -> None:
        if len(self.report.findings) >= MAX_FINDINGS:
            self.report.complete = False
            if not self._limited:
                self._limited = True
                rule = RULES["CS001"]
                self.report.findings.append(Finding(
                    "CS001", "warning", None, None, rule.title,
                    "Finding limit reached; remaining findings were not recorded.", rule.suggestion, rule.reference,
                ))
            return
        rule = RULES[rule_id]
        self.report.findings.append(Finding(
            rule_id, severity or rule.severity, self._index(path), self.doc.line(path),
            rule.title, detail or rule.detail, rule.suggestion, rule.reference,
            self._index(related) if related else None, self.doc.line(related) if related else None,
        ))

    def _index(self, path: tuple[Any, ...]) -> int | None:
        if len(path) >= 2 and path[0] == "services":
            return self.indices.get(path[1])
        return None

    def incomplete(self, path: tuple[Any, ...], reason: str) -> None:
        self.report.complete = False
        if path not in self._coverage_paths:
            self._coverage_paths.add(path)
            self.add("CS001", path, detail=reason)

    def check_unknown(self, value: Any, path: tuple[Any, ...]) -> bool:
        if has_variable(value):
            self.incomplete(path, "A checked field contains unresolved Compose interpolation. Defaults and environment values are intentionally not resolved.")
            return True
        return False

    def run(self) -> Report:
        data = self.doc.data
        if data.get("include"):
            self.external = True
            self.incomplete(("include",), "External Compose includes are not opened or merged.")
        services = data.get("services")
        if not isinstance(services, dict) or not services:
            self.incomplete(("services",), "No nonempty services mapping was available in the explicit document.")
            return self.report
        self.services = services
        self.indices = {name: i for i, name in enumerate(services, start=1)}
        self.report.service_count = len(services)
        if len(services) > MAX_SERVICES:
            self.incomplete(("services",), "Declared services exceed the analysis limit.")
            return self.report
        if any(isinstance(s, dict) and s.get("extends") is not None for s in services.values()):
            self.external = True
        for name, value in services.items():
            path = ("services", name)
            self.graph[name] = set()
            if not isinstance(value, dict):
                self.incomplete(path, "A service definition is not a mapping.")
                self.health[name] = "unknown"
                continue
            if value.get("extends") is not None:
                self.incomplete(path+("extends",), "Extended service definitions are not resolved.")
            if value.get("provider") is not None:
                self.incomplete(path+("provider",), "Provider-managed services are not evaluated.")
            self.check_security(value, path)
            self.check_ports(name, value, path)
            self.check_mounts(value, path)
            self.check_image(value, path)
            self.health[name] = self.check_health(value, path)
        self.check_top_volumes(data)
        for name, value in services.items():
            if isinstance(value, dict):
                self.check_dependencies(name, value, ("services", name))
        self.check_cycles()
        self.check_conflicts()
        return self.report

    def check_security(self, service: dict, path: tuple[Any, ...]) -> None:
        if "privileged" in service:
            key = path+("privileged",)
            priv = service["privileged"]
            if not self.check_unknown(priv, key):
                enabled = as_bool(priv)
                if enabled is True:
                    self.add("CS101", key)
                elif enabled is None:
                    self.incomplete(key, "Privileged flag does not have a recognized literal boolean value.")
        for field in ("network_mode", "pid", "ipc"):
            value = service.get(field)
            key = path+(field,)
            if value is None or self.check_unknown(value, key):
                continue
            if value == "host":
                self.add("CS102", key)
            elif not isinstance(value, str):
                self.incomplete(key, "Host namespace field is not a scalar.")
            elif value.startswith(("service:", "container:")):
                self.incomplete(key, "Effective namespace sharing with another service or container is not resolved.")
        if service.get("devices"):
            self.add("CS106", path+("devices",), detail="The service requests host device access; the actual device permissions are not evaluated.")
        if service.get("volumes_from"):
            self.incomplete(path+("volumes_from",), "Inherited mounts from another service or container are not resolved.")
        for field in ("cap_add", "security_opt"):
            entries = service.get(field)
            if entries is None:
                continue
            key = path+(field,)
            if not isinstance(entries, list):
                self.incomplete(key, "Security options must be a list for these checks.")
                continue
            for i, value in enumerate(entries):
                item = key+(i,)
                if self.check_unknown(value, item):
                    continue
                if not isinstance(value, str):
                    self.incomplete(item, "Security option is not a scalar.")
                    continue
                if field == "cap_add":
                    if value.upper().removeprefix("CAP_") in HIGH_CAPS:
                        self.add("CS106", item)
                else:
                    low = value.lower().replace(":", "=")
                    if low in {"seccomp=unconfined", "apparmor=unconfined", "label=disable", "no-new-privileges=false"}:
                        self.add("CS106", item)

    def check_ports(self, name: str, service: dict, path: tuple[Any, ...]) -> None:
        ports = service.get("ports")
        if ports is None:
            return
        key = path+("ports",)
        if not isinstance(ports, list):
            self.incomplete(key, "Published port entries must be a list for this check.")
            return
        if ports and service.get("network_mode") == "host":
            self.add("CS201", key)
        for i, raw in enumerate(ports):
            item = key+(i,)
            if self.check_unknown(raw, item):
                continue
            try:
                binding = parse_port(raw)
            except (ValueError, TypeError):
                self.incomplete(item, "Published port syntax is unsupported or invalid; no binding conclusion was made.")
                continue
            if binding.non_loopback:
                sensitive = any(binding.target[0] <= p <= binding.target[1] for p in SENSITIVE_PORTS)
                self.add("CS104" if sensitive else "CS108", item)
            if len(self.ports) >= MAX_BINDINGS:
                self.incomplete(key, "Port binding count exceeds cross-service collision analysis limit.")
                continue
            self.ports.append((name, item, binding))

    def check_mounts(self, service: dict, path: tuple[Any, ...]) -> None:
        volumes = service.get("volumes")
        if volumes is None:
            return
        key = path+("volumes",)
        if not isinstance(volumes, list):
            self.incomplete(key, "Mount entries must be a list for this check.")
            return
        for i, raw in enumerate(volumes):
            item = key+(i,)
            if self.check_unknown(raw, item):
                continue
            try:
                mount = parse_mount(raw)
            except (ValueError, TypeError):
                self.incomplete(item, "Mount syntax is unsupported or invalid; no host-path conclusion was made.")
                continue
            socket_mount = socket_path(mount.target) or (mount.kind in {"bind", "npipe"} and socket_path(mount.source))
            if socket_mount:
                self.add("CS103", item)
            if not socket_mount and mount.kind in {"bind", "npipe"} and mount.source:
                if uncertain_bind(mount.source):
                    self.incomplete(item, "Home-relative or parent-traversing bind path is not resolved.")
                elif risky_bind(mount.source):
                    self.add("CS105", item, severity="warning" if mount.read_only else "error",
                             detail="A read-only mount still exposes sensitive host data." if mount.read_only else
                             "A writable mount exposes a broad or sensitive host path.")

    def check_top_volumes(self, data: dict) -> None:
        volumes = data.get("volumes")
        if volumes is None:
            return
        if not isinstance(volumes, dict):
            self.incomplete(("volumes",), "Top-level volumes are not a mapping.")
            return
        for name, volume in volumes.items():
            if not isinstance(volume, dict):
                continue
            opts = volume.get("driver_opts")
            if opts is None:
                continue
            key = ("volumes", name, "driver_opts")
            if not isinstance(opts, dict):
                self.incomplete(key, "Volume driver options are not a mapping.")
                continue
            device = opts.get("device")
            mode = opts.get("o")
            if self.check_unknown(device, key+("device",)) or self.check_unknown(mode, key+("o",)):
                continue
            if isinstance(mode, str) and any(x.strip() in {"bind", "rbind"} for x in mode.split(",")):
                if not isinstance(device, str) or not device:
                    self.incomplete(key, "Bind-backed volume has an unknown device path.")
                elif socket_path(device):
                    self.add("CS103", key+("device",))
                elif uncertain_bind(device):
                    self.incomplete(key+("device",), "Bind-backed volume path is not resolved.")
                elif risky_bind(device):
                    self.add("CS105", key+("device",), detail="A bind-backed named volume references a broad or sensitive host path.")

    def check_image(self, service: dict, path: tuple[Any, ...]) -> None:
        image = service.get("image")
        if image in (None, ""):
            if service.get("extends") is not None or service.get("provider") is not None:
                return
            build = service.get("build")
            if build is None or build == "":
                self.add("CS210", path)
            elif not isinstance(build, (str, dict)):
                self.incomplete(path+("build",), "Build configuration is not a supported scalar or mapping.")
            elif isinstance(build, str) and self.check_unknown(build, path+("build",)):
                return
            return
        key = path+("image",)
        if self.check_unknown(image, key):
            return
        if not isinstance(image, str):
            self.incomplete(key, "Image reference is not a scalar.")
            return
        if "@" in image:
            import re
            digest = image.rsplit("@", 1)[-1]
            if not re.fullmatch(r"sha256:[0-9a-fA-F]{64}", digest):
                self.incomplete(key, "Image digest format is not recognized by this static check.")
            return
        tail = image.rsplit("/", 1)[-1]
        if ":" not in tail or tail.rsplit(":", 1)[-1] in {"", "latest"}:
            self.add("CS107", key)

    def check_health(self, service: dict, path: tuple[Any, ...]) -> str:
        health = service.get("healthcheck")
        key = path+("healthcheck",)
        if health is None:
            self.add("CS203", path)
            return "unknown"
        if not isinstance(health, dict):
            self.incomplete(key, "Healthcheck definition is not a mapping.")
            return "unknown"
        if "disable" in health:
            disable = health["disable"]
            if self.check_unknown(disable, key+("disable",)):
                return "unknown"
            flag = as_bool(disable)
            if flag is None:
                self.incomplete(key+("disable",), "Healthcheck disable flag is not a recognized boolean.")
                return "unknown"
            if flag:
                self.add("CS203", key+("disable",), detail="Compose explicitly disables the healthcheck.")
                return "disabled"
        test = health.get("test")
        if test is None:
            self.add("CS203", key)
            return "unknown"
        item = key+("test",)
        if self.check_unknown(test, item):
            return "unknown"
        if test == ["NONE"]:
            self.add("CS203", item, detail="Compose explicitly disables the healthcheck.")
            return "disabled"
        if isinstance(test, str):
            if not test.strip() or test.strip() in {"true", ":", "exit 0", "/bin/true", "/usr/bin/true"}:
                self.add("CS204", item, detail="Healthcheck is empty or appears to report constant success without testing readiness.")
                return "suspect"
            return "declared"
        if not isinstance(test, list) or not test or not all(isinstance(x, str) for x in test):
            self.add("CS204", item)
            self.incomplete(item, "Healthcheck test has an unsupported command shape.")
            return "unknown"
        if test[0] not in {"CMD", "CMD-SHELL"} or len(test) < 2 or not test[1].strip():
            self.add("CS204", item)
            return "suspect"
        if (test[0] == "CMD" and any(x in {"&&", "||", "|", ";", ">", "<"} for x in test[1:])) or (test[0] == "CMD-SHELL" and len(test) != 2):
            self.add("CS204", item)
            return "suspect"
        if len(test) == 2 and test[1].strip() in {"true", ":", "exit 0", "/bin/true", "/usr/bin/true"}:
            self.add("CS204", item, detail="Healthcheck appears to report constant success without testing readiness.")
            return "suspect"
        return "declared"

    def check_dependencies(self, name: str, service: dict, path: tuple[Any, ...]) -> None:
        deps = service.get("depends_on")
        key = path+("depends_on",)
        if deps is None:
            return
        if isinstance(deps, list):
            entries = [(target, {}, key+(i,)) for i, target in enumerate(deps)]
        elif isinstance(deps, dict):
            entries = [(target, settings, key+(target,)) for target, settings in deps.items()]
        else:
            self.incomplete(key, "depends_on is not a list or a mapping.")
            return
        for target, settings, item in entries:
            if not isinstance(target, str) or not isinstance(settings, dict):
                self.incomplete(item, "Dependency declaration is not in a supported form.")
                continue
            if self.check_unknown(target, item):
                continue
            condition = settings.get("condition", "service_started")
            required = settings.get("required", True)
            if self.check_unknown(condition, item) or self.check_unknown(required, item):
                continue
            required_bool = as_bool(required)
            if required_bool is None or condition not in ("service_started", "service_healthy", "service_completed_successfully"):
                self.incomplete(item, "Dependency condition or required flag is not in a supported form.")
                continue
            if target not in self.services:
                if self.external:
                    self.incomplete(item, "Dependency may be provided by an unresolved include or extends definition.")
                else:
                    self.add("CS208" if required_bool else "CS211", item)
                continue
            self.graph[name].add(target)
            related = ("services", target)
            if condition == "service_healthy":
                state = self.health.get(target, "unknown")
                if state == "disabled":
                    self.add("CS205", item, related=related+("healthcheck",))
                elif state in {"unknown", "suspect"}:
                    if state == "suspect":
                        self.add("CS206", item, related=related+("healthcheck",),
                                 detail="The target declares a suspicious healthcheck form; actual readiness is not established.")
                    else:
                        self.add("CS206", item, related=related)
            elif condition == "service_started":
                self.add("CS207", item, related=related)

    def check_cycles(self) -> None:
        try:
            TopologicalSorter(self.graph).prepare()
        except CycleError as exc:
            # The exception contains raw service names; use only the line and ordinal.
            cycle = exc.args[1] if len(exc.args) > 1 else []
            path = ("services", cycle[0], "depends_on") if cycle else ("services",)
            self.add("CS209", path)

    def check_conflicts(self) -> None:
        for (a, a_path, x), (b, b_path, y) in combinations(self.ports, 2):
            if (a != b or x != y) and host_overlap(x, y):
                self.add("CS202", a_path, related=b_path)
                if self._limited:
                    return


def scan(document: Document) -> Report:
    return Scanner(document).run()
