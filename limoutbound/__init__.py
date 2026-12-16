"""lim-outbound — three technical outbound rules for the agent.

T1 — secrets do not leave Hermes: masked in the final reply (``transform_llm_output``),
     blocked in ``write_file`` / ``patch`` / ``terminal`` / ``execute_code`` / ``browser_exec`` /
     ``fact_store`` arguments and in ``operations[]`` / ``tasks[]`` of ``memory`` / ``skill_manage`` /
     ``delegate_task`` (``pre_tool_call``).
T2 — private paths and terms do not reach ``web_search`` / ``web_extract`` / ``browser_exec`` /
     ``execute_code``.
K8 — a long reply without a cross-check record is not sent in full: the text is kept as a draft and
     a short notice goes instead (``crosscheck_gate``); switched off, the reply is only marked.

This module is the shared plumbing: where settings and logs live, how they are read and written.
``LIM_HOME`` points at the settings folder (by default ``lim-outbound`` under ``HERMES_HOME``, Hermes'
own settings root); logs live in the sibling ``logs`` folder, so tests and the ``lim-crosscheck``
script redirect everything with one variable. Nothing here raises on a missing or broken file —
defaults apply instead.
"""
from __future__ import annotations

import json
import os
import threading
from datetime import datetime
from pathlib import Path

LIM_HOME_ENV = "LIM_HOME"
HERMES_HOME_ENV = "HERMES_HOME"
# assembled from pieces like the markers in paths.py: no file of this plugin may hold a literal its own detectors recognise
DEFAULT_HERMES_HOME = "~" + "/.her" + "mes"
SETTINGS_DIRNAME = "lim-outbound"
HELD_DIRNAME = "held-replies"  # drafts of held replies: <logs>/held-replies = <HERMES_HOME>/logs/held-replies

RULE_KEYS = (
    "mask_secrets_in_reply", "block_secret_writes", "block_private_paths_in_web", "crosscheck_marker",
    "crosscheck_gate",
)
DEFAULT_CONFIG = {
    "mask_secrets_in_reply": True,
    "block_secret_writes": True,
    "block_private_paths_in_web": True,
    "crosscheck_marker": True,
    "crosscheck_threshold_chars": 1500,
    "crosscheck_gate": True,
    "crosscheck_gate_head_chars": 700,
    "held_dir": "",  # empty = <logs folder>/held-replies, i.e. <HERMES_HOME>/logs/held-replies
}

_write_lock = threading.Lock()


def lim_home() -> Path:
    """The settings folder: ``LIM_HOME`` when it is set (tests and the script use it), otherwise
    ``lim-outbound`` under ``HERMES_HOME`` — Hermes' own settings root, the folder Hermes itself
    uses when the variable is unset."""
    override = os.environ.get(LIM_HOME_ENV)
    if override:
        return Path(override).expanduser()
    return Path(os.environ.get(HERMES_HOME_ENV) or DEFAULT_HERMES_HOME).expanduser() / SETTINGS_DIRNAME


def logs_dir() -> Path:
    return lim_home().parent / "logs"


def config_path() -> Path:
    return lim_home() / "config.json"


def allow_path() -> Path:
    return lim_home() / "allow.txt"


def private_terms_path() -> Path:
    return lim_home() / "private-terms.txt"


def crosscheck_log_path() -> Path:
    return logs_dir() / "crosscheck.jsonl"


def plugin_log_path() -> Path:
    return logs_dir() / "lim-outbound.log"


def held_dir_path(cfg: dict) -> Path:
    """The folder for held drafts: ``held_dir`` from the config (``~`` allowed), or
    ``<logs>/held-replies`` — ``<HERMES_HOME>/logs/held-replies`` outside tests — when it is empty."""
    raw = str(cfg.get("held_dir") or "").strip()
    return Path(raw).expanduser() if raw else logs_dir() / HELD_DIRNAME


def _positive_int(cfg: dict, key: str) -> None:
    value = cfg[key]
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        cfg[key] = DEFAULT_CONFIG[key]


def load_config() -> dict:
    """``config.json`` over :data:`DEFAULT_CONFIG`. Wrong-typed values fall back to the defaults,
    so a broken file leaves every rule switched on rather than switching one off by accident."""
    cfg = dict(DEFAULT_CONFIG)
    try:
        raw = json.loads(config_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return cfg
    if isinstance(raw, dict):
        for key in cfg:
            if key in raw:
                cfg[key] = raw[key]
    for key in RULE_KEYS:
        if not isinstance(cfg[key], bool):
            cfg[key] = DEFAULT_CONFIG[key]
    _positive_int(cfg, "crosscheck_threshold_chars")
    _positive_int(cfg, "crosscheck_gate_head_chars")
    if not isinstance(cfg["held_dir"], str):
        cfg["held_dir"] = DEFAULT_CONFIG["held_dir"]
    return cfg


def read_lines(path: Path) -> list[str]:
    """Non-empty lines without ``#`` comments. A missing or unreadable file is an empty list."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return []
    return [line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def append_private(path: Path, line: str) -> None:
    """Append one line to a file that is created with mode 0600 (folder included). Never raises."""
    try:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        opener = lambda name, flags: os.open(name, flags, 0o600)  # noqa: E731
        with _write_lock, open(path, "a", encoding="utf-8", opener=opener) as handle:
            handle.write(line if line.endswith("\n") else line + "\n")
    except OSError:
        pass


def log_event(event: str, **fields) -> None:
    """One JSON line in ``lim-outbound.log``. Callers pass types and positions, never secret values."""
    try:
        line = json.dumps({"ts": now_iso(), "event": event, **fields}, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        line = json.dumps({"ts": now_iso(), "event": event, "note": "unserializable fields dropped"})
    append_private(plugin_log_path(), line)
