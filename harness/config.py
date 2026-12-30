"""Configuration loader with pure-stdlib YAML subset parser and schema validator.

Automatically upgrades to PyYAML and jsonschema when installed, while remaining
100% functional using only Python's standard library.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any


class ConfigError(ValueError):
    """Raised when configuration parsing, inheritance, or schema validation fails."""


def _strip_yaml_comment(line: str) -> str:
    """Strip # comments outside single or double quotes."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return line[:idx]
    return line


def _parse_scalar(raw: str) -> Any:
    """Parse a YAML scalar or inline list/dict literal."""
    val = raw.strip()
    if val == "":
        return None
    if val == "{}":
        return {}
    if val == "[]":
        return []
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part) for part in _split_inline(inner)]
    if val.startswith("{") and val.endswith("}"):
        inner = val[1:-1].strip()
        if not inner:
            return {}
        out: dict[str, Any] = {}
        for part in _split_inline(inner):
            key, sep, rest = part.partition(":")
            if not sep:
                raise ConfigError(f"Invalid inline mapping entry: {part!r}")
            out[str(_parse_scalar(key.strip()))] = _parse_scalar(rest.strip())
        return out
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        try:
            return json.loads(val)
        except json.JSONDecodeError as exc:
            raise ConfigError(f"Invalid double-quoted YAML string: {val!r}") from exc
    if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
        return val[1:-1].replace("''", "'")
    lowered = val.lower()
    if lowered in ("null", "~"):
        return None
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    if val.isdigit() or (val.startswith("-") and val[1:].isdigit()):
        return int(val)
    return val


def _split_inline(text: str) -> list[str]:
    """Split a comma-separated inline YAML list/map respecting quotes."""
    parts: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    for ch in text:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_double:
            buf.append(ch)
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        if ch == "," and not in_single and not in_double:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def parse_yaml_stdlib(text: str) -> Any:
    """Parse the YAML subset used by Harness configs using only stdlib."""
    raw_lines: list[tuple[int, str]] = []
    for line in text.splitlines():
        cleaned = _strip_yaml_comment(line).rstrip()
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        raw_lines.append((indent, cleaned.lstrip(" ")))

    if not raw_lines:
        return None

    def parse_block(index: int, expected_indent: int) -> tuple[Any, int]:
        _, content = raw_lines[index]
        if content.startswith("- ") or content == "-":
            return parse_list(index, expected_indent)
        return parse_dict(index, expected_indent)

    def parse_list(index: int, expected_indent: int) -> tuple[list[Any], int]:
        items: list[Any] = []
        while index < len(raw_lines):
            indent, content = raw_lines[index]
            if indent < expected_indent:
                break
            if indent > expected_indent:
                raise ConfigError(f"Unexpected indentation in list at: {content!r}")
            if not (content.startswith("- ") or content == "-"):
                break
            after = content[2:].strip() if content.startswith("- ") else ""
            index += 1
            if after == "":
                if index < len(raw_lines) and raw_lines[index][0] > expected_indent:
                    child, index = parse_block(index, raw_lines[index][0])
                    items.append(child)
                else:
                    items.append(None)
            else:
                items.append(_parse_scalar(after))
        return items, index

    def parse_dict(index: int, expected_indent: int) -> tuple[dict[str, Any], int]:
        mapping: dict[str, Any] = {}
        while index < len(raw_lines):
            indent, content = raw_lines[index]
            if indent < expected_indent:
                break
            if indent > expected_indent:
                raise ConfigError(f"Unexpected indentation in mapping at: {content!r}")
            if content.startswith("- "):
                break
            key, sep, rest = content.partition(":")
            if not sep:
                raise ConfigError(f"Expected 'key: value' mapping entry, got: {content!r}")
            key_name = key.strip()
            if (len(key_name) >= 2 and key_name[0] == key_name[-1] and key_name[0] in ("'", '"')):
                key_name = str(_parse_scalar(key_name))
            after = rest.strip()
            index += 1
            if after == "":
                if index < len(raw_lines) and raw_lines[index][0] > expected_indent:
                    child, index = parse_block(index, raw_lines[index][0])
                    mapping[key_name] = child
                else:
                    mapping[key_name] = None
            else:
                mapping[key_name] = _parse_scalar(after)
        return mapping, index

    result, next_idx = parse_block(0, raw_lines[0][0])
    if next_idx != len(raw_lines):
        raise ConfigError(f"Trailing unparsed YAML line: {raw_lines[next_idx][1]!r}")
    return result


def load_yaml(path: Path, *, force_stdlib: bool = False) -> Any:
    """Load a YAML file, preferring PyYAML unless force_stdlib=True."""
    text = path.read_text(encoding="utf-8")
    if not force_stdlib:
        try:
            import yaml  # type: ignore[import-untyped]

            return yaml.safe_load(text)
        except ImportError:
            pass
    return parse_yaml_stdlib(text)


def deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """Recursively merge dicts; lists and scalars in override replace base."""
    merged = copy.deepcopy(base)
    for key, value in override.items():
        if key in merged and isinstance(merged[key], dict) and isinstance(value, dict):
            merged[key] = deep_merge(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged


def _matches_type(value: Any, expected: str) -> bool:
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "null":
        return value is None
    return True


def validate_schema_stdlib(instance: Any, schema: dict[str, Any], path: str = "$") -> list[str]:
    """Lightweight Draft 2020-12 subset validator using only Python stdlib."""
    errors: list[str] = []

    if "type" in schema:
        expected_types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_matches_type(instance, t) for t in expected_types):
            errors.append(f"{path}: expected type {expected_types}, got {type(instance).__name__}")
            return errors

    if "enum" in schema and instance not in schema["enum"]:
        errors.append(f"{path}: value {instance!r} not in enum {schema['enum']}")

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(f"{path}: value {instance} < minimum {schema['minimum']}")

    if isinstance(instance, dict):
        props = schema.get("properties", {})
        for req in schema.get("required", []):
            if req not in instance:
                errors.append(f"{path}: missing required property {req!r}")
        additional = schema.get("additionalProperties", True)
        for key, val in instance.items():
            child_path = f"{path}.{key}"
            if key in props:
                errors.extend(validate_schema_stdlib(val, props[key], child_path))
            elif additional is False:
                errors.append(f"{path}: unexpected additional property {key!r}")
            elif isinstance(additional, dict):
                errors.extend(validate_schema_stdlib(val, additional, child_path))

    if isinstance(instance, list) and "items" in schema:
        item_schema = schema["items"]
        for idx, item in enumerate(instance):
            errors.extend(validate_schema_stdlib(item, item_schema, f"{path}[{idx}]"))

    return errors


def validate_schema(instance: Any, schema: dict[str, Any], *, force_stdlib: bool = False) -> list[str]:
    """Validate an instance against a JSON Schema, upgrading to jsonschema if available."""
    if not force_stdlib:
        try:
            import jsonschema  # type: ignore[import-untyped]

            validator = jsonschema.Draft202012Validator(schema)
            return [
                f"$.{'.'.join(str(p) for p in err.path) or ''}: {err.message}".replace("$.: ", "$: ")
                for err in sorted(validator.iter_errors(instance), key=lambda e: list(e.path))
            ]
        except ImportError:
            pass
    return validate_schema_stdlib(instance, schema)


def load_schema(name: str) -> dict[str, Any]:
    """Load one of the bundled JSON schemas."""
    schema_path = Path(__file__).resolve().parent / "schemas" / name
    return json.loads(schema_path.read_text(encoding="utf-8"))


def _resolve_extends(config_path: Path, seen: set[Path], *, force_stdlib: bool = False) -> dict[str, Any]:
    resolved = config_path.resolve()
    if resolved in seen:
        raise ConfigError(f"Circular profile inheritance detected: {resolved}")
    seen.add(resolved)
    if not resolved.exists():
        raise ConfigError(f"Config or profile not found: {resolved}")

    data = load_yaml(resolved, force_stdlib=force_stdlib)
    if not isinstance(data, dict):
        raise ConfigError(f"Config root must be a mapping: {resolved}")

    extends = data.get("extends")
    if extends:
        parent_path = (resolved.parent / extends).resolve()
        if not parent_path.exists():
            # Fallback: resolve relative to repo root / profiles
            alt = Path(__file__).resolve().parent.parent / extends
            if alt.exists():
                parent_path = alt.resolve()
        parent_data = _resolve_extends(parent_path, seen, force_stdlib=force_stdlib)
        merged = deep_merge(parent_data, {k: v for k, v in data.items() if k != "extends"})
        merged["extends"] = extends
        return merged
    return data


def load_config(config_path: Path, *, force_stdlib: bool = False) -> dict[str, Any]:
    """Load, inherit, and validate harness.yaml against harness.schema.json."""
    merged = _resolve_extends(config_path, set(), force_stdlib=force_stdlib)
    schema = load_schema("harness.schema.json")
    errors = validate_schema(merged, schema, force_stdlib=force_stdlib)
    if errors:
        raise ConfigError("Invalid harness configuration:\n  - " + "\n  - ".join(errors))
    return merged
