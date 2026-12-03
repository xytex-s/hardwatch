"""OpenSSH server configuration.

Two sources, best first:

1. ``sshd -T`` prints the *effective* configuration: every setting after
   includes and built-in defaults are applied. It needs root, because sshd
   must load its host keys before it will print anything.
2. Parsing ``/etc/ssh/sshd_config`` ourselves, following ``Include`` lines and
   applying a small table of OpenSSH defaults. Works as a normal user and on
   an offline root, but can only approximate what sshd really does.

The written file alone is never the whole truth. On Debian and Ubuntu the
main file starts with ``Include /etc/ssh/sshd_config.d/*.conf``, and for each
keyword sshd uses the *first* value it reads, so a drop-in file silently
overrides anything set later in the main file.
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from types import MappingProxyType

from hardwatch.system import SystemAccessError, SystemView

SSHD_CONFIG = "/etc/ssh/sshd_config"
MAX_INCLUDE_DEPTH = 16  # sshd itself refuses deeper nesting; this also stops include loops

# Defaults for the keywords hardwatch checks, from the OpenSSH sshd_config(5)
# man page (OpenSSH 7.0 and later). Only used when parsing files; sshd -T
# reports defaults itself.
OPENSSH_DEFAULTS: Mapping[str, str] = MappingProxyType(
    {
        "permitrootlogin": "prohibit-password",
    }
)

SOURCE_EFFECTIVE = "sshd -T (effective configuration)"
SOURCE_DEFAULT = "OpenSSH default (not set in any config file)"

_LINE = re.compile(r"(?P<key>[^\s=]+)(?:\s*=\s*|\s+)(?P<value>.*)")


@dataclass(frozen=True)
class SshdConfig:
    """The OpenSSH server configuration as hardwatch understands it.

    ``settings`` keys are lower-case keywords. ``origins`` says where each value
    came from (a file path, sshd -T, or the default), for evidence and fixes.
    ``match_keywords`` lists keywords set inside ``Match`` blocks: those can
    override the global value for some users or addresses.
    """

    settings: Mapping[str, str]
    origins: Mapping[str, str]
    source: str
    defined_in: Mapping[str, str] = field(default_factory=dict)
    match_keywords: frozenset[str] = frozenset()
    files_read: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()

    def get(self, keyword: str) -> str | None:
        return self.settings.get(keyword.lower())

    def origin(self, keyword: str) -> str:
        return self.origins.get(keyword.lower(), "unknown")

    def file_for(self, keyword: str) -> str | None:
        """The config file that sets ``keyword``, if any file does."""
        return self.defined_in.get(keyword.lower())


@dataclass
class _ParseState:
    settings: dict[str, str] = field(default_factory=dict)
    origins: dict[str, str] = field(default_factory=dict)
    match_keywords: set[str] = field(default_factory=set)
    files_read: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def collect_sshd(view: SystemView) -> SshdConfig | None:
    """Return the SSH server configuration, or None if OpenSSH server is not installed."""
    if not view.exists(SSHD_CONFIG):
        return None

    state = _ParseState()
    _parse_file(view, SSHD_CONFIG, state, depth=0)

    effective = _effective_config(view)
    if effective is not None:
        settings = effective
        origins = {key: _file_origin_or(key, state, SOURCE_EFFECTIVE) for key in effective}
        source = SOURCE_EFFECTIVE
    else:
        settings = dict(state.settings)
        origins = dict(state.origins)
        for key, value in OPENSSH_DEFAULTS.items():
            if key not in settings:
                settings[key] = value
                origins[key] = SOURCE_DEFAULT
        source = "parsed config files"
        state.notes.append(
            "sshd -T was not available (it needs root), so the config files were parsed "
            "directly; this approximates sshd's behaviour"
        )

    return SshdConfig(
        settings=MappingProxyType(settings),
        origins=MappingProxyType(origins),
        source=source,
        defined_in=MappingProxyType(dict(state.origins)),
        match_keywords=frozenset(state.match_keywords),
        files_read=tuple(state.files_read),
        notes=tuple(state.notes),
    )


def _effective_config(view: SystemView) -> dict[str, str] | None:
    try:
        result = view.run("sshd-effective-config")
    except SystemAccessError:
        return None
    if not result.ok:
        return None
    settings: dict[str, str] = {}
    for line in result.stdout.splitlines():
        key, _, value = line.strip().partition(" ")
        if key:
            settings.setdefault(key.lower(), value.strip())
    return settings or None


def _file_origin_or(key: str, state: _ParseState, fallback: str) -> str:
    # sshd -T gives the value but not where it came from; the file parse often knows.
    found = state.origins.get(key)
    return f"{fallback}; set in {found}" if found else fallback


def _parse_file(view: SystemView, path: str, state: _ParseState, depth: int) -> None:
    if depth > MAX_INCLUDE_DEPTH:
        state.notes.append(f"stopped following Include at {path}: nested too deeply")
        return
    try:
        text = view.read_text(path)
    except (OSError, SystemAccessError) as exc:
        state.notes.append(f"could not read {path}: {type(exc).__name__}")
        return
    state.files_read.append(path)

    in_match = False
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parsed = _LINE.fullmatch(line)
        if parsed is None:
            continue
        key = parsed["key"].lower()
        value = _unquote(parsed["value"].strip())

        if key == "match":
            # A Match block lasts until the next Match or the end of the file.
            # "Match all" returns to global settings.
            in_match = value.lower() != "all"
            continue
        if key == "include":
            for included in _expand_include(view, value, state):
                _parse_file(view, included, state, depth + 1)
            continue
        if in_match:
            state.match_keywords.add(key)
            continue
        if key not in state.settings:  # first value wins, as in sshd
            state.settings[key] = value
            state.origins[key] = path


def _expand_include(view: SystemView, value: str, state: _ParseState) -> list[str]:
    """Expand an Include line. Supports a wildcard in the file name only."""
    paths: list[str] = []
    for pattern in value.split():
        pure = PurePosixPath(pattern)
        if not pure.is_absolute():
            pure = PurePosixPath("/etc/ssh") / pure  # relative includes are relative to /etc/ssh
        if any(ch in str(pure.parent) for ch in "*?["):
            state.notes.append(f"Include {pattern}: wildcards in directory names are not supported")
            continue
        if not any(ch in pure.name for ch in "*?["):
            paths.append(str(pure))
            continue
        try:
            names = view.list_dir(str(pure.parent))
        except (OSError, SystemAccessError):
            continue  # like sshd, a pattern that matches nothing is not an error
        paths.extend(str(pure.parent / n) for n in names if fnmatch.fnmatchcase(n, pure.name))
    return paths


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] == '"':
        return value[1:-1]
    return value
