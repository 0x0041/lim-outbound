"""Test helpers.

``load_plugin`` imports the plugin exactly as ``hermes_cli/plugins_loader._load_directory_module``
does (plugins_loader.py:950-959): the plugin folder becomes a package whose ``__path__`` is that
folder, so the relative imports inside ``__init__.py`` run for real. ``LimCase`` gives every test a
temporary ``LIM_HOME`` (settings folder) with the logs in its sibling ``logs`` folder.
"""
import importlib.util
import json
import os
import sys
import tempfile
import types
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True

PLUGIN_DIR = Path(__file__).resolve().parent.parent
SCRIPT = PLUGIN_DIR / "scripts" / "lim-crosscheck"  # scripts/lim-crosscheck inside the plugin folder
MODULE = "hermes_plugins.lim_outbound"


def load_plugin():
    # the loader installs the namespace parent first (plugins_loader.py:939-943); relative imports need it
    if "hermes_plugins" not in sys.modules:
        parent = types.ModuleType("hermes_plugins")
        parent.__path__ = []  # type: ignore[attr-defined]
        parent.__package__ = "hermes_plugins"
        sys.modules["hermes_plugins"] = parent
    for name in [n for n in sys.modules if n == MODULE or n.startswith(MODULE + ".")]:
        del sys.modules[name]
    spec = importlib.util.spec_from_file_location(
        MODULE, PLUGIN_DIR / "__init__.py", submodule_search_locations=[str(PLUGIN_DIR)])
    module = importlib.util.module_from_spec(spec)
    module.__package__ = MODULE
    module.__path__ = [str(PLUGIN_DIR)]
    sys.modules[MODULE] = module
    spec.loader.exec_module(module)
    return module


class LimCase(unittest.TestCase):
    plugin = None

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name) / "lim-outbound"
        self.home.mkdir()
        self.logs = Path(tmp.name) / "logs"
        # The terminal tool bridges the agent's session env into this process: a test run from a delegated
        # child or a Kanban worker would otherwise see their markers, and the gate would skip every reply.
        env = mock.patch.dict(os.environ, {"LIM_HOME": str(self.home), "HERMES_DELEGATED_CHILD_CONTEXT": "",
                                           "HERMES_SESSION_SOURCE": ""})
        env.start()
        self.addCleanup(env.stop)
        if LimCase.plugin is None:
            LimCase.plugin = load_plugin()
        self.plugin = LimCase.plugin
        self.secrets, self.paths, self.crosscheck = self.plugin.secrets, self.plugin.paths, self.plugin.crosscheck
        self.core = sys.modules[MODULE + ".limoutbound"]
        self.journal = self.logs / "crosscheck.jsonl"
        self.held = self.logs / "held-replies"  # the gate's default draft folder (<logs>/held-replies)

    def gate_off(self):
        """The K8 behaviour before the gate (marker only). Tests of the journal lookup assert on that
        marker; the ``Gate`` classes test the gate itself."""
        self.write_config(crosscheck_gate=False)

    def draft_path(self, held_notice):
        """The draft file a held notice points at: the ``MEDIA:`` line right after the notice (the
        reply's own ``MEDIA:`` lines, if any, follow it)."""
        line = held_notice.split(self.crosscheck.GATE_NOTICE, 1)[1].strip().splitlines()[0]
        assert line.startswith("MEDIA:"), line
        return Path(line[len("MEDIA:"):])

    def same_second(self, *records):
        """Append records with one identical timestamp (the script writes seconds only)."""
        ts = datetime.now().astimezone().isoformat(timespec="seconds")
        for record in records:
            self.add_record(ts_text=ts, **record)

    def write_config(self, **overrides):
        data = dict(self.core.DEFAULT_CONFIG)
        data.update(overrides)
        (self.home / "config.json").write_text(json.dumps(data), encoding="utf-8")

    def add_record(self, *, kind="crosscheck", status="ok", session_id=None, age_minutes=0, reason=None,
                   record_id="rec-1", verdict=None, ts_text=None):
        ts = ts_text or (datetime.now().astimezone() - timedelta(minutes=age_minutes)).isoformat(timespec="seconds")
        record = {"id": record_id, "ts": ts, "kind": kind, "status": status, "session_id": session_id}
        if reason is not None:
            record["reason"] = reason
        if verdict is not None:
            record["verdict"] = verdict
        self.journal.parent.mkdir(parents=True, exist_ok=True)
        with open(self.journal, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")

    def read_journal(self):
        if not self.journal.exists():
            return []
        return [json.loads(line) for line in self.journal.read_text(encoding="utf-8").splitlines()]

    def read_events(self):
        path = self.logs / "lim-outbound.log"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]

    def long_text(self, length, prefix="Answer."):
        """``length`` characters; the default has no whitespace, so the K8 length (non-whitespace
        characters) equals ``length``."""
        body = (prefix * (length // len(prefix) + 1))[:length]
        assert len(body) == length
        return body
