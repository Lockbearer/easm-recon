"""Customizable per-tool flags: built-in defaults, named profiles, optional
config.json overrides, and CLI pass-through.

Project and user files replace defaults per tool and profiles by name.
The selected profile takes precedence, then CLI arguments are appended.
Validation covers JSON structure only, not external option semantics.
"""
from __future__ import annotations

import json
import os

# Default tunable flags per tool (identical to the original defaults).
DEFAULT_FLAGS = {
    "dnsx": ["-a", "-aaaa", "-cname", "-ns", "-resp", "-silent"],
    "httpx": ["-silent", "-status-code", "-title", "-web-server", "-tech-detect",
              "-tls-grab", "-cdn", "-location", "-follow-redirects"],
    "tlsx": ["-silent", "-so", "-expired", "-self-signed", "-mismatched",
             "-tls-version", "-cipher"],
    "cdncheck": ["-silent", "-resp"],
    "nmap": ["-Pn", "-T4", "--host-timeout", "4m", "--version-light",
             "--top-ports", "1000", "-sV"],
    "naabu": ["-silent", "-s", "c", "-top-ports", "1000"],
    "nuclei": ["-severity", "low,medium,high,critical", "-no-color",
               "-timeout", "8", "-retries", "1", "-stats", "-si", "15"],
    "subfinder": ["-silent"],
}

# Named presets. A profile only lists the tools it changes; others fall back to
# DEFAULT_FLAGS. Keep the tunable flags only (no I/O flags).
PROFILES = {
    "default": {},
    "fast": {
        "nmap": ["-Pn", "-T4", "--host-timeout", "2m", "--version-light", "--top-ports", "100"],
        "nuclei": ["-severity", "high,critical", "-no-color", "-timeout", "8",
                   "-retries", "1", "-stats", "-si", "15", "-tags", "cve,exposure,misconfig"],
    },
    "deep": {
        "nmap": ["-Pn", "-T4", "--host-timeout", "10m", "--version-all", "-sC", "-p-"],
        "nuclei": ["-severity", "info,low,medium,high,critical", "-no-color",
                   "-timeout", "10", "-retries", "2", "-stats", "-si", "15"],
    },
}

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class ConfigError(ValueError):
    """Safe for display. Never include user-provided names, paths or values."""


class _JsonObject(dict):
    """Keep the duplicate position until the containing field is known."""

    def __init__(self, pairs):
        super().__init__()
        self.duplicate = None
        for index, (key, value) in enumerate(pairs, 1):
            if key in self and self.duplicate is None:
                self.duplicate = index
            self[key] = value


def _require_object(obj, location):
    if not isinstance(obj, dict):
        raise ConfigError(f"{location} must be an object")
    if isinstance(obj, _JsonObject) and obj.duplicate is not None:
        raise ConfigError(f"{location}: duplicate JSON field at entry {obj.duplicate}")


def _valid_text(value):
    return (isinstance(value, str) and "\x00" not in value
            and not any(0xD800 <= ord(char) <= 0xDFFF for char in value))


def _validate_tools(mapping, location):
    _require_object(mapping, location)
    for index, (tool, args) in enumerate(mapping.items(), 1):
        if tool not in DEFAULT_FLAGS:
            raise ConfigError(f"{location} entry {index} has an unknown tool")
        if not isinstance(args, list) or not all(map(_valid_text, args)):
            raise ConfigError(f"{location}.{tool} requires a list of valid strings")


def validate(cfg):
    _require_object(cfg, "root")
    for index, key in enumerate(cfg, 1):
        if key not in ("flags", "profiles", "_comment"):
            raise ConfigError(f"root entry {index} has an unknown field")
    if not isinstance(cfg.get("_comment", ""), str):
        raise ConfigError("_comment must be a string")
    _validate_tools(cfg.get("flags", {}), "flags")
    profiles = cfg.get("profiles", {})
    _require_object(profiles, "profiles")
    for index, (name, spec) in enumerate(profiles.items(), 1):
        if not _valid_text(name) or not name.strip() or not name.isprintable():
            raise ConfigError(f"profiles[{index}] requires a printable name")
        _validate_tools(spec, f"profiles[{index}]")


def _load_json_overrides():
    layers = []
    for label, path in (("project", os.path.join(_ROOT, "config.json")),
                        ("user", os.path.expanduser("~/.easm/config.json"))):
        try:
            with open(path, encoding="utf-8-sig") as stream:
                cfg = json.load(stream, object_pairs_hook=_JsonObject)
            validate(cfg)
        except FileNotFoundError:
            continue
        except ConfigError as error:
            return f"{label} config.json: {error}"
        except json.JSONDecodeError as error:
            return f"{label} config.json: invalid JSON at line {error.lineno}, column {error.colno}"
        except UnicodeError:
            return f"{label} config.json: expected UTF-8"
        except (ValueError, RecursionError):
            return f"{label} config.json: invalid JSON or excessive nesting"
        except OSError:
            return f"{label} config.json: cannot read file"
        layers.append(cfg)
    for cfg in layers:
        DEFAULT_FLAGS.update(cfg.get("flags", {}))
        PROFILES.update(cfg.get("profiles", {}))
    return None


CONFIG_ERROR = _load_json_overrides()


def profile_names():
    return sorted(PROFILES.keys())


def flags_for(tool, profile="default", extra=None):
    """Resolve the tunable flag list for a tool: profile override or default,
    then append any CLI pass-through args (`extra`)."""
    if CONFIG_ERROR:
        raise ConfigError(CONFIG_ERROR)
    prof = PROFILES.get(profile, {})
    base = list(prof.get(tool, DEFAULT_FLAGS.get(tool, [])))
    if extra:
        base += list(extra)
    return base
