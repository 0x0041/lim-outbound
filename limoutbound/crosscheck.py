"""Rule K8 — a long reply without a cross-check record is not sent in full.

Records are written by ``scripts/lim-crosscheck`` (``done`` / ``failed`` / ``exempt``) into
``logs/crosscheck.jsonl`` as JSON lines: ``{"id", "ts", "kind", "status", "session_id", ...}``.
A record counts when it is younger than 30 minutes and belongs to the same session. The script takes that
session from ``--session`` or from ``HERMES_SESSION_ID`` (the terminal tool exports the agent's own session id).
A record written with an explicit ``--no-session`` counts for any session, but only for
:data:`NO_SESSION_MAX_AGE` — it is a weak "checked somewhere" signal, not a per-session one.

The gate (the owner's decision): a long reply with no record at all is held. The full text is written to
``logs/held-replies/<YYYYMMDD-HHMMSS>-<first 8 characters of the session id>.md`` (mode 0600) and the reply
becomes the head of the text, a notice and a ``MEDIA:`` line with that file, followed by the ``MEDIA:``
lines of the cut-off tail. A ``failed`` record is an honest state and still sends the whole text with its
marker; ``ok`` and ``exempt`` change nothing. When the draft cannot be written, the whole text goes out
with the old marker — a reply is never lost. Delegated children and Kanban workers report to the agent,
which checks them itself (the owner reads the main session's replies), so the gate leaves them alone.
"""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timedelta
from pathlib import Path
from typing import Mapping, Optional

from . import crosscheck_log_path, held_dir_path, load_config, log_event

MAX_AGE = timedelta(minutes=30)
NO_SESSION_MAX_AGE = timedelta(minutes=10)  # a record without session_id is trusted briefly and for any session
FUTURE_TOLERANCE = timedelta(minutes=5)  # small clock skew between the script and the agent
NO_CHECK_MARK = "\n\n> ⚠ Cross-check was not performed."
FAILED_MARK = "\n\n> ⚠ Cross-check failed: {reason}"
GATE_NOTICE = ("> ⚠ This long reply has not been checked and is not sent in full. "
               "The complete text is in the draft below; the verified version follows after an independent cross-check.")
HELD_SESSION_CHARS = 8
# Sessions whose replies go to the agent, not to the owner (Hermes sources the plugin was written against):
# an in-process delegate_task child runs with ``platform="subagent"`` (agent/subagents/spawn.py; the hook gets
# it as a keyword), a spawned descendant of a child carries HERMES_DELEGATED_CHILD_CONTEXT
# (agent/delegation_context.py), a Kanban worker runs with HERMES_SESSION_SOURCE=kanban
# (hermes_cli/kanban_db_dispatch.py, gateway/session_kanban.py).
CHILD_PLATFORM = "subagent"
CHILD_ENV_MARKER = "HERMES_DELEGATED_CHILD_CONTEXT"
SOURCE_ENV = "HERMES_SESSION_SOURCE"
WORKER_SESSION_SOURCE = "kanban"
REASON_PLATFORM, REASON_CHILD, REASON_WORKER, REASON_CONFIG = (
    f"platform:{CHILD_PLATFORM}", "env:delegated_child", "env:kanban_worker", "config")
_FENCE = re.compile(r"(`{3,}|~{3,})")
TEXT, CODE, MEDIA = "text", "code", "media"


def _is_closing(stripped: str, fence: str) -> bool:
    """A closing fence: the same character, at least as long, and nothing after it on the line."""
    marker = _FENCE.match(stripped)
    return bool(marker and marker.group(1)[0] == fence[0] and len(marker.group(1)) >= len(fence)
                and not stripped[marker.end():].strip())


def _kinds(lines: list[str]) -> list[str]:
    """A kind per line: :data:`CODE` inside a correctly closed fence pair, :data:`MEDIA` for a ``MEDIA:``
    line outside code, :data:`TEXT` otherwise. Only a closed pair is code — an opening fence that nothing
    closes (or a would-be closing fence with a tail) hides nothing: it and everything after it stay text.
    A closing fence ends the block opened by the first still-open fence before it (CommonMark), so a
    paragraph between two blocks is never swallowed. One pass: an opening fence known to be unclosed
    settles every later fence of the same character that is at least as long, so thousands of stray
    fences cost one forward search per distinct length instead of one per fence."""
    kinds = [TEXT] * len(lines)
    unclosed: dict[str, int] = {}  # fence character -> shortest opening of that character known to be unclosed
    index = 0
    while index < len(lines):
        stripped = lines[index].lstrip()
        marker = _FENCE.match(stripped)
        if marker:
            fence = marker.group(1)
            if unclosed.get(fence[0], 1 << 30) > len(fence):
                closing = next((j for j in range(index + 1, len(lines)) if _is_closing(lines[j].lstrip(), fence)), None)
                if closing is not None:
                    kinds[index:closing + 1] = [CODE] * (closing + 1 - index)
                    index = closing + 1
                    continue
                unclosed[fence[0]] = min(unclosed.get(fence[0], len(fence)), len(fence))
            index += 1
            continue
        if stripped.startswith("MEDIA:"):
            kinds[index] = MEDIA
        index += 1
    return kinds


def visible_text(text: str) -> str:
    """The reply without correctly closed fenced code blocks and ``MEDIA:`` lines — what the owner reads."""
    return "\n".join(line for kind, line in zip(_kinds(text.splitlines()), text.splitlines()) if kind == TEXT)


def media_lines(text: str) -> list[str]:
    """``MEDIA:`` lines outside code blocks, in their original order."""
    return [line for kind, line in zip(_kinds(text.splitlines()), text.splitlines()) if kind == MEDIA]


def visible_length(text: str) -> int:
    """Non-whitespace characters of the visible text: blank lines, indentation and table padding are not
    what makes a reply long."""
    return sum(1 for ch in visible_text(text) if not ch.isspace())


def _open_fence_offset(text: str) -> int:
    """Offset of the first fence line that nothing closes inside ``text``; -1 when there is none.
    Works on line offsets, so CRLF text is measured correctly."""
    raw = text.splitlines(keepends=True)
    offset = 0
    for kind, line in zip(_kinds(text.splitlines()), raw):
        if kind == TEXT and _FENCE.match(line.lstrip()):
            return offset
        offset += len(line)
    return -1


def _parse_ts(value) -> Optional[datetime]:
    try:
        parsed = datetime.fromisoformat(str(value))
    except (TypeError, ValueError):
        return None
    return parsed if parsed.tzinfo else parsed.astimezone()


def read_records(path: Path) -> list[dict]:
    """Parsed JSON lines; a missing file, bad JSON or a non-object line yields nothing."""
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return []
    records: list[dict] = []
    for line in lines:
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if isinstance(record, dict):
            records.append(record)
    return records


def lookup(log_path: Path, session_id: str = "", now: Optional[datetime] = None) -> Optional[dict]:
    """The newest fresh record for this session: one of that session is fresh for :data:`MAX_AGE`,
    one written without a session only for :data:`NO_SESSION_MAX_AGE` (and for any session). With a
    ``session_id`` only records of that session or session-less ones count; without it any fresh record does.
    Records are appended, so of two with the same timestamp the later line is the newer one."""
    now = now or datetime.now().astimezone()
    candidates: list[tuple[datetime, int, dict]] = []  # (ts, line number, record)
    for index, record in enumerate(read_records(log_path)):
        ts = _parse_ts(record.get("ts"))
        if ts is None:
            continue
        max_age = MAX_AGE if record.get("session_id") not in (None, "") else NO_SESSION_MAX_AGE
        if -FUTURE_TOLERANCE <= now - ts < max_age:
            candidates.append((ts, index, record))
    if session_id:
        candidates = [c for c in candidates if c[2].get("session_id") in (None, "", session_id)]
    if not candidates:
        return None
    return max(candidates)[2]  # the newest; records are appended, so on an equal ts the later line wins


def skip_reason(platform: str = "", environ: Optional[Mapping[str, str]] = None) -> Optional[str]:
    """Why the gate must not hold this reply — a delegated child's session or a Kanban worker's one
    (replies there go to the agent, which checks them itself) — or None. Environment markers and the hook's
    ``platform`` keyword only: the hook may run on a worker thread, so Hermes' ContextVars are not read."""
    env = os.environ if environ is None else environ
    if str(platform or "").strip().lower() == CHILD_PLATFORM:
        return REASON_PLATFORM
    if str(env.get(CHILD_ENV_MARKER) or "").strip():
        return REASON_CHILD
    if str(env.get(SOURCE_ENV) or "").strip().lower() == WORKER_SESSION_SOURCE:
        return REASON_WORKER
    return None


def is_child_or_worker(platform: str = "", environ: Optional[Mapping[str, str]] = None) -> bool:
    """:func:`skip_reason` as a yes/no."""
    return skip_reason(platform, environ) is not None


def head_of(text: str, limit: int) -> str:
    """The start of ``text``, at most ``limit`` characters, cut after a paragraph, else after a line,
    else after a word — never in the middle of a word while any boundary fits, and never inside an
    open fence (the notice and the ``MEDIA:`` line would render as code): the cut moves to the fence."""
    if len(text) <= limit:
        return text
    window = text[:max(limit, 0)]
    for separator in ("\n\n", "\n", " "):
        cut = window.rfind(separator)
        if cut > 0:
            window = window[:cut]
            break
    head = window.rstrip()
    fence = _open_fence_offset(head)
    return head if fence < 1 else head[:fence].rstrip()


def held_file_name(session_id: str, now: datetime) -> str:
    """``<YYYYMMDD-HHMMSS>-<first 8 characters of the session id>.md``; characters a file name cannot hold become ``_``."""
    safe = re.sub(r"[^A-Za-z0-9_-]", "_", str(session_id or ""))[:HELD_SESSION_CHARS] or "nosession"
    return f"{now.strftime('%Y%m%d-%H%M%S')}-{safe}.md"


def write_held(text: str, directory: Path, session_id: str = "", now: Optional[datetime] = None) -> Optional[Path]:
    """Write the full reply into ``directory`` as a new 0600 file (folder created with 0700) and return
    its path. A second hold in the same second gets ``-2`` and so on — an earlier draft is never
    overwritten. Returns None when the write failed, and logs the error class: never raises."""
    try:
        directory = Path(directory)
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        base = directory / held_file_name(session_id, now or datetime.now().astimezone())
        for attempt in range(1, 100):
            path = base if attempt == 1 else base.with_name(f"{base.stem}-{attempt}{base.suffix}")
            try:
                descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                break
            except FileExistsError:
                continue
        else:
            raise FileExistsError(str(base))
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
        return path
    except OSError as exc:
        log_event("error", where="transform_llm_output", step="held", error=type(exc).__name__)
        return None


def hold(text: str, *, cfg: dict, session_id: str = "", now: Optional[datetime] = None) -> Optional[tuple[str, Path]]:
    """The gate for one reply: ``(notice, draft path)`` or None when the draft could not be written.
    The notice is the head of the text, the notice line and ``MEDIA:<draft path>``; the ``MEDIA:`` lines
    of the cut-off tail follow it in their original order (the ones inside the head are already there).
    Raises on a bug; :func:`mark_if_unchecked` catches that."""
    path = write_held(text, held_dir_path(cfg), session_id, now)
    if path is None:
        return None
    # the head never reaches the threshold: a misconfigured head size cannot let the whole reply through
    head = head_of(text, min(cfg["crosscheck_gate_head_chars"], cfg["crosscheck_threshold_chars"] - 1))
    media = [f"MEDIA:{os.path.abspath(path)}", *media_lines(text[len(head):])]
    parts = (head, GATE_NOTICE, "\n".join(media))
    return "\n\n".join(part for part in parts if part), path


def mark_if_unchecked(text: str, *, session_id: str = "", config: Optional[dict] = None,
                      log_path: Optional[Path] = None, now: Optional[datetime] = None,
                      platform: str = "") -> str:
    """Apply K8 to a long reply. With a fresh ``ok`` or ``exempt`` record the text is unchanged; with a
    ``failed`` one it gets that marker. Without any record the gate (``crosscheck_gate``) holds the
    text — a short notice with the draft file replaces it — unless it is off, the session is a child's
    or a worker's, or the draft could not be written: then the text goes out with the old marker.
    Logs one ``crosscheck`` line per long reply: length, record presence and its id; for a reply that
    went out with the old marker although the gate is on — why (``gate``, ``reason``)."""
    cfg = config if config is not None else load_config()
    length = visible_length(text)
    if length <= cfg["crosscheck_threshold_chars"]:
        return text
    record = lookup(Path(log_path) if log_path else crosscheck_log_path(), session_id, now)
    fields = {"length": length, "session_id": session_id or None, "record": None, "record_id": None}
    if record is None:
        gate, reason = "skipped", None if cfg["crosscheck_gate"] else REASON_CONFIG
        if reason is None:
            reason = skip_reason(platform)
        if reason is None:
            try:
                held = hold(text, cfg=cfg, session_id=session_id, now=now)
            except Exception as exc:  # a bug in the gate must not cost the reply: the old marker stays
                log_event("error", where="transform_llm_output", step="gate", error=type(exc).__name__)
                held = None
            if held is not None:
                log_event("crosscheck", **fields, status="held", marker=True, held_file=held[1].name)
                return held[0]
            gate, reason = "failed", None
        log_event("crosscheck", **fields, status="absent", marker=True, gate=gate, reason=reason)
        return text + NO_CHECK_MARK
    fields.update(record=True, record_id=record.get("id"), record_session=record.get("session_id") or None)
    reason = str(record.get("reason") or "no reason given")
    if record.get("kind") == "exempt":
        log_event("crosscheck", **fields, status="exempt", marker=False,
                  message=f"long reply sent without a cross-check: {reason}")
        return text
    if record.get("status") == "ok":
        log_event("crosscheck", **fields, status="ok", marker=False)
        return text
    log_event("crosscheck", **fields, status="failed", marker=True)
    return text + FAILED_MARK.format(reason=reason)
