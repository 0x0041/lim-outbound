"""lim-outbound — outbound guardrails for the agent as Hermes plugin hooks (see README.md).

Hook contracts, taken from the Hermes sources the plugin was written against:
  pre_tool_call(tool_name, args, task_id, session_id, tool_call_id, turn_id, api_request_id,
                middleware_trace, conversation_id, ...)          — hermes_cli/plugins.py:1320-1324
      returns {"action": "block", "message": ...} to veto (plugins.py:1345-1348), None to proceed
  transform_llm_output(response_text, session_id, model, platform, turn_id, ...)
                                                                 — agent/turn_finalizer.py:549-557
      the first callback returning a non-empty string replaces the reply; None leaves it as is
      ``platform`` is "subagent" for a delegate_task child (agent/subagents/spawn.py) — rule K8's gate
      does not hold children's and Kanban workers' replies (limoutbound/crosscheck.py)
``post_llm_call`` is an observer whose return value is discarded (turn_finalizer.py:507-520), so it
is not used for changing text.

Failure policy (the owner's decision): a crash inside this plugin's own checks never blocks a tool and
never withholds a reply — the hooks catch it, write ``event: error`` to the journal and let the
call through. Only a healthy detector enforces the rules. (Hermes itself fails closed on a hook
that raises or times out, hermes_cli/plugins_dispatch.py:60-68; a timeout is outside our control.)
"""
from __future__ import annotations

import logging
import re

from .limoutbound import DEFAULT_CONFIG, allow_path, load_config, log_event, private_terms_path, read_lines
from .limoutbound import crosscheck, paths, secrets

log = logging.getLogger(__name__)

RULE_T1, RULE_T2 = "T1", "T2"
WEB_FIELDS = {"web_search": ("query",), "web_extract": ("urls",), "browser_exec": ("code",), "execute_code": ("code",)}
WRITE_FIELDS = {"write_file": ("content",), "patch": ("new_string",), "terminal": ("command",),
                "execute_code": ("code",), "browser_exec": ("code",), "fact_store": ("content",)}
# Text that goes into durable stores or spreads to other agents sits inside a list argument:
# tool -> (list argument, text fields of each item). Medium confidence blocks there like in file edits,
# except ``delegate_task``: task texts legitimately quote ``api_key=…`` from documentation.
NESTED_WRITE_FIELDS = {
    "memory": ("operations", ("content",)),
    "skill_manage": ("operations", ("content", "new_string", "file_content")),
    "delegate_task": ("tasks", ("context", "goal")),
}
T1_TOOLS = frozenset(WRITE_FIELDS) | frozenset(NESTED_WRITE_FIELDS)
# ``key: value`` shaped text (medium confidence) is everywhere in code and commands — tests, examples,
# parsers — so there only hard credentials (high confidence) block; file edits block both.
MEDIUM_PASSES = {"terminal", "execute_code", "browser_exec", "delegate_task"}
ALLOW_HINT = ("If this is a false positive (the value is not a secret), add the value as its own line to allow.txt "
              "in the settings folder (LIM_HOME, by default lim-outbound under HERMES_HOME).")
# ``execute_code`` goes through T2 only when the code itself reaches the web: local scripts mention home
# paths all the time and are not web queries. Heuristic — a call to the web tools, a non-local URL, or a
# shell fetcher. Calls to the machine's own services (127.0.0.1, localhost) do not count; a URL assembled
# from variables without a literal ``http(s)://`` is not seen.
_WEB_CALL = re.compile(
    r"(?i)\\b(?:web_search|web_extract)\\s*\\("
    r"|https?://(?!(?:127\\.0\\.0\\.1|localhost|\\[::1\\])(?::|\\b))"
    r"|\\b(?:curl|wget)\\b"
)


def _describe(located) -> str:
    return ", ".join(finding.describe() + (f", field {where}" if where else "") for finding, where in located)


def _findings(tool_name: str, args: dict, allow) -> list[tuple]:
    """``(finding, field path)`` pairs: plain text arguments first, then items of a list argument.
    A missing argument, a non-list container or a non-object item yields nothing."""
    located = []
    for field in WRITE_FIELDS.get(tool_name, ()):
        value = args.get(field)
        if isinstance(value, str):
            located.extend((finding, field) for finding in secrets.find_secrets(value, allow))
    if tool_name in NESTED_WRITE_FIELDS:
        container, fields = NESTED_WRITE_FIELDS[tool_name]
        items = args.get(container)
        for index, item in enumerate(items if isinstance(items, list) else []):
            if not isinstance(item, dict):
                continue
            for field in fields:
                value = item.get(field)
                if isinstance(value, str):
                    located.extend((finding, f"{container}[{index}].{field}") for finding in secrets.find_secrets(value, allow))
    return located


def check_write(tool_name: str, args: dict, allow=()) -> str | None:
    """Rule T1 for file edits, commands, code and the nested tools (``memory``, ``skill_manage``,
    ``delegate_task``, ``fact_store``): block message or None. High confidence blocks everywhere;
    medium confidence blocks everywhere except :data:`MEDIUM_PASSES`."""
    located = _findings(tool_name, args, allow)
    high = [(finding, where) for finding, where in located if finding.confidence == secrets.HIGH]
    medium = [(finding, where) for finding, where in located if finding.confidence == secrets.MEDIUM]
    if high:
        return (f"BLOCKED by lim-outbound ({RULE_T1}): a secret was found in {tool_name}: {_describe(high)}. "
                "Secrets must not be written into files, commands, code or memory — put the value into a secret store and use the variable name.")
    if medium and tool_name not in MEDIUM_PASSES:
        return (f"BLOCKED by lim-outbound ({RULE_T1}): {tool_name} carries something that looks like a secret: {_describe(medium)}. "
                f"{ALLOW_HINT}")
    return None


def check_web(tool_name: str, args: dict, terms=()) -> str | None:
    """Rule T2 for ``web_search`` / ``web_extract`` / ``browser_exec`` / ``execute_code``: block message or None."""
    found = []
    for field in WEB_FIELDS[tool_name]:
        value = args.get(field)
        parts = value if isinstance(value, list) else [value]
        for index, part in enumerate(parts):
            if isinstance(part, str):
                if tool_name == "execute_code" and not _WEB_CALL.search(part):
                    continue  # local code that merely mentions a path is not a web query
                found.extend(f"{hit.describe()}, field {field}" + (f"[{index}]" if isinstance(value, list) else "")
                             for hit in paths.find_private_terms(part, terms))
    if not found:
        return None
    return (f"BLOCKED by lim-outbound ({RULE_T2}): private data was found in {tool_name}: {', '.join(found)}. "
            "Reformulate without home paths, the Hermes settings folder, personal stores or private terms — search by the generic name.")


def _pre_tool_call(tool_name=None, args=None, session_id="", **kwargs):
    """Rule T2 first, then T1. Returns a block directive or None — also None when a check crashed
    (logged as ``error``): a broken detector must not block the assistant. A block that an earlier,
    healthy check already produced survives a later crash."""
    args = args if isinstance(args, dict) else {}
    message = rule = None
    try:
        cfg = load_config()
        if tool_name in WEB_FIELDS and cfg["block_private_paths_in_web"]:
            message, rule = check_web(tool_name, args, read_lines(private_terms_path())), RULE_T2
        if message is None and tool_name in T1_TOOLS and cfg["block_secret_writes"]:
            message, rule = check_write(tool_name, args, read_lines(allow_path())), RULE_T1
    except Exception as exc:
        log.warning("lim-outbound: a tool check crashed, the tool runs unchecked: %s", exc)
        log_event("error", where="pre_tool_call", tool=tool_name, error=type(exc).__name__)
    if message:
        log_event("block", tool=tool_name, rule=rule, session_id=session_id or None, message=message)
        return {"action": "block", "message": message}
    return None


def _transform_llm_output(response_text=None, session_id="", **kwargs):
    if not isinstance(response_text, str) or not response_text:
        return None
    try:
        cfg = load_config()
    except Exception:  # load_config does not raise on I/O or JSON problems; this is a guard for bugs
        cfg = dict(DEFAULT_CONFIG)
    text = out = response_text
    if cfg["mask_secrets_in_reply"]:
        try:
            out, findings = secrets.mask_secrets(text, read_lines(allow_path()))
        except Exception as exc:  # the reply must go out even when the detector is broken — deliberate fail-open
            log.warning("lim-outbound: the secret detector crashed, the reply goes out unmasked: %s", exc)
            log_event("error", where="transform_llm_output", step="mask", error=type(exc).__name__)
            findings = []
        for finding in findings:
            log_event("mask", where="reply", type=finding.type, confidence=finding.confidence,
                      line=finding.line, pos=finding.start)
    if cfg["crosscheck_marker"]:
        try:
            out = crosscheck.mark_if_unchecked(out, session_id=session_id, config=cfg, platform=kwargs.get("platform"))
        except Exception as exc:
            log.warning("lim-outbound: the cross-check step crashed, the reply goes out unmarked: %s", exc)
            log_event("error", where="transform_llm_output", step="crosscheck", error=type(exc).__name__)
    return out if out != text else None


def register(ctx) -> None:
    ctx.register_hook("pre_tool_call", _pre_tool_call)
    ctx.register_hook("transform_llm_output", _transform_llm_output)
