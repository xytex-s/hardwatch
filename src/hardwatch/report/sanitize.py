"""Make untrusted text safe to print.

Values in findings come from files and logs that an attacker may control: a
username in auth.log, a value in a config file. Printed raw, they can:

* send terminal escape sequences (ESC ...) that recolour, retitle or rewrite
  the admin's terminal, or hide lines of the report;
* add newlines that forge extra, fake report lines;
* use Unicode bidirectional controls to make text display in a different
  order from how it is stored (the "Trojan Source" trick).

Every such character is replaced with a visible escape like ``\\x1b``, so the
reader sees that something odd was there instead of having it acted on.
"""

from __future__ import annotations

import re

# C0 controls (including ESC, CR, LF, TAB), DEL and C1 controls,
# plus Unicode bidi embedding, override and isolate characters.
_UNSAFE = re.compile("[\x00-\x1f\x7f-\x9f‪-‮⁦-⁩]")


def _escape(match: re.Match[str]) -> str:
    code = ord(match.group())
    return f"\\x{code:02x}" if code <= 0xFF else f"\\u{code:04x}"


def clean(text: str) -> str:
    """Return ``text`` with every control or bidi character made visible and inert."""
    return _UNSAFE.sub(_escape, text)
