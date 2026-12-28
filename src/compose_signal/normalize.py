"""Small, conservative normalizers for fields the scanner understands."""
from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import ntpath
import posixpath
import re
from typing import Any

PortInterval = tuple[int, int]
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


def has_variable(value: Any) -> bool:
    """Compose $$ escapes a dollar. Never evaluate defaults or read env."""
    if isinstance(value, str):
        return re.search(r"\$(?:\{|[A-Za-z_])", value.replace("$$", "")) is not None
    if isinstance(value, list):
        return any(has_variable(item) for item in value)
    if isinstance(value, dict):
        return any(has_variable(item) for item in value.values())
    return False


def as_bool(value: Any) -> bool | None:
    if type(value) is bool:
        return value
    if isinstance(value, str):
        if value.lower() in {"true", "yes", "on"}:
            return True
        if value.lower() in {"false", "no", "off"}:
            return False
    return None


def _interval(value: Any, zero_dynamic: bool = False) -> PortInterval | None:
    if not isinstance(value, (int, str)) or type(value) is bool:
        raise ValueError
    text = str(value)
    if zero_dynamic and text in {"", "0"}:
        return None
    if not re.fullmatch(r"[0-9]{1,5}(?:-[0-9]{1,5})?", text):
        raise ValueError
    parts = text.split("-")
    low, high = int(parts[0]), int(parts[-1])
    if not (1 <= low <= high <= 65535):
        raise ValueError
    return low, high


@dataclass(frozen=True)
class Binding:
    target: PortInterval
    published: PortInterval | None
    host: IPAddress | None
    protocol: str

    @property
    def non_loopback(self) -> bool:
        return self.host is None or not self.host.is_loopback


def parse_port(value: Any) -> Binding:
    host: Any = None
    published: Any = None
    protocol: Any = "tcp"
    if isinstance(value, dict):
        target = value.get("target")
        published = value.get("published")
        host = value.get("host_ip")
        protocol = value.get("protocol", "tcp")
    elif isinstance(value, (str, int)) and type(value) is not bool:
        text = str(value)
        if "/" in text:
            text, protocol = text.rsplit("/", 1)
        if text.startswith("["):
            end = text.find("]")
            if end < 0 or text[end+1:end+2] != ":":
                raise ValueError
            host = text[1:end]
            tail = text[end+2:].split(":")
            if len(tail) != 2:
                raise ValueError
            published, target = tail
        else:
            parts = text.split(":")
            if len(parts) == 1:
                target = parts[0]
            elif len(parts) == 2:
                published, target = parts
            elif len(parts) == 3:
                host, published, target = parts
            else:
                raise ValueError
    else:
        raise ValueError
    if not isinstance(protocol, str) or protocol.lower() not in {"tcp", "udp", "sctp"}:
        raise ValueError
    address = None
    if host not in (None, ""):
        if not isinstance(host, str):
            raise ValueError
        address = ipaddress.ip_address(host)
    target_range = _interval(target)
    assert target_range is not None
    published_range = None if published is None else _interval(published, zero_dynamic=True)
    return Binding(target_range, published_range, address, protocol.lower())


def host_overlap(a: Binding, b: Binding) -> bool:
    if a.protocol != b.protocol or a.published is None or b.published is None:
        return False
    if a.published[0] > b.published[1] or b.published[0] > a.published[1]:
        return False
    if a.host is None or b.host is None:
        return True
    if a.host == b.host:
        return True
    # A wildcard v6 bind may also accept v4 depending on the host configuration.
    if a.host.version == b.host.version:
        return a.host.is_unspecified or b.host.is_unspecified
    return (a.host.version == 6 and a.host.is_unspecified) or (b.host.version == 6 and b.host.is_unspecified)


@dataclass(frozen=True)
class Mount:
    source: str | None
    target: str
    kind: str
    read_only: bool


def _mount_parts(text: str) -> list[str]:
    parts: list[str] = []
    current = ""
    for i, ch in enumerate(text):
        if ch == ":":
            # Ignore drive-letter colon in either source or container target.
            if len(current) == 1 and current.isascii() and current.isalpha() and text[i+1:i+2] in {"/", "\\"}:
                current += ch
            else:
                parts.append(current)
                current = ""
        else:
            current += ch
    return parts + [current]


def _is_path(value: str) -> bool:
    return value.startswith(("/", ".", "~", "\\")) or re.match(r"^[A-Za-z]:[/\\]", value) is not None


def parse_mount(value: Any) -> Mount:
    if isinstance(value, str):
        parts = _mount_parts(value)
        if len(parts) == 1:
            if not parts[0]:
                raise ValueError
            return Mount(None, parts[0], "volume", False)
        if len(parts) not in (2, 3) or not parts[0] or not parts[1]:
            raise ValueError
        options = parts[2].split(",") if len(parts) == 3 else []
        if "ro" in options and "rw" in options:
            raise ValueError
        return Mount(parts[0], parts[1], "bind" if _is_path(parts[0]) else "volume", "ro" in options)
    if not isinstance(value, dict):
        raise ValueError
    kind = value.get("type", "volume")
    if kind not in {"bind", "volume", "tmpfs", "npipe", "image", "cluster"}:
        raise ValueError
    target = value.get("target")
    source = value.get("source")
    ro = as_bool(value.get("read_only", False))
    if not isinstance(target, str) or not target or ro is None:
        raise ValueError
    if source is not None and not isinstance(source, str):
        raise ValueError
    if kind in {"bind", "npipe"} and not source:
        raise ValueError
    return Mount(source, target, kind, ro)


def _windows_path(value: str) -> bool:
    normalized = value.replace("\\", "/")
    return bool(re.match(r"^[A-Za-z]:[/\\]", value)) or value.startswith("\\") or normalized.startswith(("//./", "//?/"))


def _normalized_path(value: str) -> str:
    if _windows_path(value):
        path = ntpath.normpath(value).replace("\\", "/").lower()
        return path[4:] if path.startswith("//?/") else path
    path = posixpath.normpath(value)
    # POSIX normpath deliberately preserves exactly two initial slashes.
    # Treat those as a possible ordinary root path for conservative checks.
    return "/" + path.lstrip("/") if path.startswith("//") else path


def socket_path(value: str | None) -> bool:
    if not value:
        return False
    normalized = _normalized_path(value).rstrip("/").lower()
    return normalized.endswith("/docker.sock") or bool(re.search(r"/pipe/docker_engine(?:_linux|_windows)?$", normalized))


def risky_bind(source: str) -> bool:
    path = _normalized_path(source)
    if _windows_path(source):
        if re.fullmatch(r"[a-z]:/?", path):
            return True
        if path.startswith("//./pipe/"):
            return True
        return bool(re.match(r"^[a-z]:/(?:windows|programdata|users)(?:/|$)", path))
    if not source.startswith("/"):
        return False
    if path in {"/", "/home", "/var", "/usr", "/opt"} or re.fullmatch(r"/home/[^/]+", path):
        return True
    sensitive = ("/etc", "/dev", "/proc", "/sys", "/run", "/var/run", "/root", "/boot",
                 "/var/lib/docker", "/var/lib/containerd", "/var/lib/kubelet")
    return any(path == name or path.startswith(name + "/") for name in sensitive)


def uncertain_bind(source: str) -> bool:
    # No home-directory expansion or filesystem resolution is performed.
    if source.startswith("~") or (source.startswith("\\") and not source.startswith("\\\\")):
        return True
    return not source.startswith("/") and not _windows_path(source) and ".." in re.split(r"[/\\]", source)
