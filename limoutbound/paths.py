"""Rule T2 — private paths and terms must not reach web search, extraction or the browser.

The built-in markers are always on; ``private-terms.txt`` adds names and phrases (one per line,
case-insensitive). A :class:`Hit` carries the marker itself — it is what the model already wrote
into the tool arguments — plus its position, so the block message can name it.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable

# Built-in markers, assembled from pieces: no file of this plugin may hold a literal that its own
# detectors recognise (tests/test_selfcheck.py) — in the order of the tuple: the macOS home
# directory prefix, the tilde shortcut, the Obsidian note-vault folder name, the Hermes settings
# folder, the legacy state folder name with its slash.
BUILTIN_TERMS: tuple[str, ...] = ("/Us" + "ers/", "~" + "/", "Obsidian" + " Vault", ".her" + "mes", ".li" + "m/")


@dataclass(frozen=True)
class Hit:
    term: str
    start: int
    line: int
    source: str  # "builtin" | "private-terms.txt"

    def describe(self) -> str:
        return f'"{self.term}" (line {self.line})'


def find_private_terms(text: str, extra_terms: Iterable[str] = ()) -> list[Hit]:
    """Every private marker in ``text``, sorted by position. Built-ins are case-sensitive (a URL
    path ``/users/`` is not a home directory); terms from ``private-terms.txt`` are not."""
    hits: list[Hit] = []
    for term in BUILTIN_TERMS:
        for match in re.finditer(re.escape(term), text):
            hits.append(Hit(term, match.start(), text.count("\n", 0, match.start()) + 1, "builtin"))
    for term in extra_terms:
        if term:
            for match in re.finditer(re.escape(term), text, flags=re.IGNORECASE):
                hits.append(Hit(term, match.start(), text.count("\n", 0, match.start()) + 1, "private-terms.txt"))
    return sorted(hits, key=lambda hit: hit.start)
