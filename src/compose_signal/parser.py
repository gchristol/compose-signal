"""Parse explicit YAML into bounded plain data without invoking any YAML constructors."""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import stat
from typing import Any

import yaml
from yaml.events import AliasEvent, DocumentStartEvent, MappingStartEvent, MappingEndEvent, ScalarEvent, SequenceStartEvent, SequenceEndEvent
from yaml.nodes import MappingNode, ScalarNode, SequenceNode

MAX_BYTES = 1024 * 1024
MAX_DEPTH = 32
MAX_ALIASES = 32
MAX_NODES = 20_000
_TAG_PREFIX = "tag:yaml.org,2002:"
_ALLOWED = {_TAG_PREFIX + name for name in ("map", "seq", "str", "int", "float", "bool", "null", "timestamp", "merge")}


class InputError(ValueError):
    """A sanitized input diagnostic. Never include a source excerpt."""

    def __init__(self, code: str, message: str, line: int | None = None):
        super().__init__(message)
        self.code, self.message, self.line = code, message, line


@dataclass
class Document:
    data: dict[str, Any]
    lines: dict[tuple[Any, ...], int]

    def line(self, path: tuple[Any, ...]) -> int | None:
        while path:
            if path in self.lines:
                return self.lines[path]
            path = path[:-1]
        return self.lines.get(())


def _line(item: Any) -> int | None:
    mark = getattr(item, "start_mark", None)
    return None if mark is None else mark.line + 1


def _fail(code: str, message: str, item: Any = None) -> None:
    raise InputError(code, message, _line(item))


def _preflight(text: str) -> None:
    """Reject excessive nesting/aliases before composing an object graph."""
    depth = aliases = nodes = documents = 0
    for event in yaml.parse(text, Loader=yaml.SafeLoader):
        if isinstance(event, DocumentStartEvent):
            documents += 1
            if documents > 1:
                _fail("multiple-documents", "Exactly one YAML document is supported.", event)
        if isinstance(event, (MappingStartEvent, SequenceStartEvent)):
            depth += 1
            if depth > MAX_DEPTH:
                _fail("depth-limit", "YAML nesting exceeds the safety limit.", event)
        elif isinstance(event, (MappingEndEvent, SequenceEndEvent)):
            depth -= 1
        if isinstance(event, AliasEvent):
            aliases += 1
            if aliases > MAX_ALIASES:
                _fail("alias-limit", "YAML alias count exceeds the safety limit.", event)
        if isinstance(event, (MappingStartEvent, SequenceStartEvent, ScalarEvent, AliasEvent)):
            nodes += 1
            if nodes > MAX_NODES:
                _fail("node-limit", "YAML node count exceeds the safety limit.", event)
            tag = getattr(event, "tag", None)
            if tag is not None and tag not in _ALLOWED:
                _fail("unsupported-tag", "Explicit YAML tag is unsupported; review the file manually.", event)


class _Decoder:
    def __init__(self) -> None:
        self.lines: dict[tuple[Any, ...], int] = {}
        self.active: set[int] = set()
        self.visits = 0

    def convert(self, node: Any, path: tuple[Any, ...] = (), depth: int = 0) -> Any:
        self.visits += 1
        if self.visits > MAX_NODES:
            _fail("node-limit", "Expanded YAML node count exceeds the safety limit.", node)
        if depth > MAX_DEPTH:
            _fail("depth-limit", "Expanded YAML nesting exceeds the safety limit.", node)
        if node.tag not in _ALLOWED:
            _fail("unsupported-tag", "YAML tag is unsupported; review the file manually.", node)
        self.lines[path] = _line(node) or 1
        if isinstance(node, ScalarNode):
            if node.tag == _TAG_PREFIX + "int" and ":" in node.value:
                _fail("ambiguous-scalar", "Ambiguous YAML sexagesimal integer; quote a port or other string value explicitly.", node)
            # Retain strings lexically (including integer-like strings and timestamps);
            # only ordinary null and boolean scalars become Python primitives.
            if node.tag == _TAG_PREFIX + "null":
                return None
            if node.tag == _TAG_PREFIX + "bool":
                v = node.value.lower()
                if v in {"true", "yes", "on"}:
                    return True
                if v in {"false", "no", "off"}:
                    return False
                _fail("invalid-boolean", "Invalid YAML boolean scalar.", node)
            return node.value

        identity = id(node)
        if identity in self.active:
            _fail("recursive-alias", "Recursive YAML aliases are not supported.", node)
        self.active.add(identity)
        try:
            if isinstance(node, SequenceNode):
                if node.tag != _TAG_PREFIX + "seq":
                    _fail("unsupported-tag", "YAML sequence has an unsupported tag.", node)
                return [self.convert(child, path + (i,), depth + 1) for i, child in enumerate(node.value)]
            if not isinstance(node, MappingNode) or node.tag != _TAG_PREFIX + "map":
                _fail("unsupported-tag", "YAML node type is unsupported.", node)
            return self._mapping(node, path, depth)
        finally:
            self.active.remove(identity)

    def _mapping(self, node: MappingNode, path: tuple[Any, ...], depth: int) -> dict:
        result: dict[str, Any] = {}
        entries: list[tuple[str, Any, Any]] = []
        seen: set[str] = set()
        merge: tuple[Any, Any] | None = None
        for key_node, value_node in node.value:
            self.visits += 1
            if self.visits > MAX_NODES:
                _fail("node-limit", "Expanded YAML node count exceeds the safety limit.", key_node)
            if not isinstance(key_node, ScalarNode) or key_node.tag not in _ALLOWED:
                _fail("complex-key", "Only scalar YAML mapping keys are supported.", key_node)
            key = key_node.value
            if key_node.tag == _TAG_PREFIX + "merge":
                if merge is not None:
                    _fail("duplicate-key", "Duplicate YAML merge key.", key_node)
                merge = key_node, value_node
                continue
            if key in seen:
                _fail("duplicate-key", "Duplicate YAML mapping key.", key_node)
            seen.add(key)
            entries.append((key, key_node, value_node))
        if merge is not None:
            key_node, value_node = merge
            inherited = self.convert(value_node, path + ("<<",), depth + 1)
            inherited_maps = inherited if isinstance(inherited, list) else [inherited]
            for item in inherited_maps:
                if not isinstance(item, dict):
                    _fail("bad-merge", "YAML merge must reference a mapping or a sequence of mappings.", value_node)
                for key, value in item.items():
                    if key not in result:
                        result[key] = value
                        self.lines[path + (key,)] = _line(key_node) or 1
        # Explicit fields override merged fields according to YAML merge semantics.
        for key, key_node, value_node in entries:
            result[key] = self.convert(value_node, path + (key,), depth + 1)
            self.lines[path + (key,)] = _line(key_node) or 1
        return result


def load_bytes(payload: bytes) -> Document:
    if len(payload) > MAX_BYTES:
        _fail("size-limit", "Input exceeds the 1 MiB safety limit.")
    try:
        text = payload.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise InputError("encoding", "Input must be UTF-8.") from None
    try:
        _preflight(text)
        root = yaml.compose(text, Loader=yaml.SafeLoader)
    except InputError:
        raise
    except (yaml.YAMLError, RecursionError):
        # PyYAML error strings can contain filenames and source snippets.
        raise InputError("invalid-yaml", "Unable to parse YAML safely.") from None
    if not isinstance(root, MappingNode):
        _fail("root-type", "Compose document must be a YAML mapping.", root)
    decoder = _Decoder()
    data = decoder.convert(root)
    return Document(data, decoder.lines)


def load_path(path: Path) -> Document:
    """Read only the requested regular file; avoid devices, pipes and final symlinks."""
    path = Path(path)
    fd = None
    try:
        meta = path.lstat()
        if not stat.S_ISREG(meta.st_mode):
            _fail("not-regular", "Input must be a regular, non-symlink file.")
        if meta.st_size > MAX_BYTES:
            _fail("size-limit", "Input exceeds the 1 MiB safety limit.")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(path, flags)
        actual = os.fstat(fd)
        if not stat.S_ISREG(actual.st_mode):
            _fail("not-regular", "Input must be a regular, non-symlink file.")
        if actual.st_size > MAX_BYTES:
            _fail("size-limit", "Input exceeds the 1 MiB safety limit.")
        if (meta.st_dev, meta.st_ino) != (actual.st_dev, actual.st_ino):
            _fail("changed-file", "Input changed while being opened; retry with a stable file.")
        with os.fdopen(fd, "rb") as handle:
            fd = None
            payload = handle.read(MAX_BYTES + 1)
    except InputError:
        raise
    except (OSError, ValueError):
        raise InputError("unreadable", "Unable to read the explicitly selected input file.") from None
    finally:
        if fd is not None:
            os.close(fd)
    return load_bytes(payload)
